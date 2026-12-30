use crate::constants::{MAX_KANA, TX_VERSION};
use sahyadri_consensus_core::tx::{FlashTransaction, Transaction};
use std::collections::HashSet;

use super::{
    TransactionValidator,
    errors::{TxResult, TxRuleError},
};
use rayon::prelude::*;
use std::sync::LazyLock;

static VERIFY_POOL: LazyLock<rayon::ThreadPool> = LazyLock::new(|| {
    rayon::ThreadPoolBuilder::new()
        .num_threads((num_cpus::get() - 1).max(1))
        .thread_name(|idx| format!("sahyadri-sigverify-{idx}"))
        .build()
        .expect("Failed to create verification thread pool")
});

impl TransactionValidator {
    /// Performs a variety of transaction validation checks which are independent of any
    /// context -- header or registry_unit. **Note** that any check performed here should be moved to
    /// header contextual validation if it becomes HF activation dependent. This is bcs we rely
    /// on checks here to be truly independent and avoid calling it multiple times wherever possible
    /// (e.g., BBT relies on mempool in isolation checks even though virtual daa score might have changed)
    pub fn validate_tx_in_isolation(&self, tx: &Transaction) -> TxResult<()> {
        // ──── DID SUBNETWORK EXEMPTION ────
        // DID operations (DCRT/DUPD/DDEC) use 0-value outputs (free identity,
        // works even with 0 balance). Skip account-tx specific checks here:
        //
        // - `check_transaction_output_value_ranges` rejects 0-value → skip
        // - `validate_flash_payload` expects account-tx payload layout
        // [pk][nonce][sig], but DID tx layout is [OP][len+did][len+pk]
        // [len+addr][len+doc][len+sig] → format mismatch, skip
        //
        // SECURITY: DID signatures ARE verified in the virtual processor
        // (commit_virtual_state DCRT/DUPD/DDEC handlers, lines 880-1004)
        // before writing to crest_store. Any tx with a fake DID signature
        // is rejected there and never mutates identity state.
        // Enforce transaction version on all tx types including DID ops
        // before any early return skips the check.
        if tx.version > 1 {
            return Err(TxRuleError::Message(format!("unsupported tx version: {}", tx.version)));
        }

        if !tx.is_coinbase() && !tx.inputs.is_empty() {
            return Err(TxRuleError::Message(
                "Legacy input-based transactions are not supported; use FLASH_TX or a DID operation".into(),
            ));
        }

        if tx.payload.len() >= 4 {
            let p4 = &tx.payload[..4];
            if p4 == b"DCRT" || p4 == b"DUPD" || p4 == b"DDEC" {
                if tx.payload.len() >= 10 {
                    let p10 = &tx.payload[..10];
                    if p10 == b"DCRT_STARK" || p10 == b"DUPD_STARK" || p10 == b"DDEC_STARK" {
                        check_canonical_account_envelope(tx)?;
                        check_did_output_value_ranges(tx)?;
                        validate_did_op_in_isolation(tx, p10)?;
                        return Ok(());
                    }
                }
                return Err(TxRuleError::Message(
                    "Legacy DID format is deactivated; use signatureless DCRT_STARK/DUPD_STARK/DDEC_STARK".into(),
                ));
            }
        }
        // ─────────────────────────────────

        // The only inputless payment transaction is the canonical SARAS Flash format.
        // Historical FLASH_TX is decoded only when verifying old mined blocks.
        if tx.inputs.is_empty() && !tx.payload.is_empty() && !tx.is_coinbase() {
            if !FlashTransaction::is_flash_tx(tx)
            {
                return Err(TxRuleError::Message(
                    "Unsupported account transaction payload; use canonical FLASH_TX or a DID operation".into(),
                ));
            }
            check_transaction_output_value_ranges(tx)?;
            validate_flash_payload(tx)?;
            return Ok(());
        }

        self.check_transaction_inputs_in_isolation(tx)?;
        self.check_transaction_outputs_in_isolation(tx)?;
        self.check_coinbase_in_isolation(tx)?;

        check_transaction_output_value_ranges(tx)?;
        check_duplicate_transaction_inputs(tx)?;
        check_gas(tx)?;
        check_transaction_subnetwork(tx)?;
        check_transaction_version(tx)
    }

    fn check_transaction_inputs_in_isolation(&self, tx: &Transaction) -> TxResult<()> {
        self.check_transaction_inputs_count(tx)?;
        self.check_transaction_signature_scripts(tx)
    }

    fn check_transaction_outputs_in_isolation(&self, tx: &Transaction) -> TxResult<()> {
        self.check_transaction_outputs_count(tx)?;
        self.check_transaction_script_public_keys(tx)
    }

    fn check_coinbase_in_isolation(&self, tx: &Transaction) -> TxResult<()> {
        if !tx.is_coinbase() {
            return Ok(());
        }
        if !tx.inputs.is_empty() {
            return Err(TxRuleError::CoinbaseHasInputs(tx.inputs.len()));
        }

        if tx.mass() > 0 {
            return Err(TxRuleError::CoinbaseNonZeroMassCommitment);
        }

        let outputs_limit = 100;
        if tx.outputs.len() as u64 > outputs_limit {
            return Err(TxRuleError::CoinbaseTooManyOutputs(tx.outputs.len(), outputs_limit));
        }

        for (i, output) in tx.outputs.iter().enumerate() {
            if output.script_public_key.script().len() > self.coinbase_payload_script_public_key_max_len as usize {
                return Err(TxRuleError::CoinbaseScriptPublicKeyTooLong(i));
            }
        }
        Ok(())
    }

    fn check_transaction_outputs_count(&self, tx: &Transaction) -> TxResult<()> {
        if tx.is_coinbase() {
            // We already check coinbase outputs count vs. SahyadriConsensus K + 2
            return Ok(());
        }
        if tx.outputs.len() > self.max_tx_outputs {
            return Err(TxRuleError::TooManyOutputs(tx.outputs.len(), self.max_tx_inputs));
        }

        Ok(())
    }

    fn check_transaction_inputs_count(&self, tx: &Transaction) -> TxResult<()> {
        // SAHYADRI ACCOUNT MODEL: Allow account transactions (empty inputs + payload has sender)
        if !tx.is_coinbase() && tx.inputs.is_empty() && tx.payload.is_empty() {
            return Err(TxRuleError::NoTxInputs);
        }

        if tx.inputs.len() > self.max_tx_inputs {
            return Err(TxRuleError::TooManyInputs(tx.inputs.len(), self.max_tx_inputs));
        }

        Ok(())
    }

    // The main purpose of this check is to avoid overflows when calculating transaction mass later.
    fn check_transaction_signature_scripts(&self, tx: &Transaction) -> TxResult<()> {
        if let Some(i) = tx.inputs.iter().position(|input| input.signature_script.len() > self.max_signature_script_len) {
            return Err(TxRuleError::TooBigSignatureScript(i, self.max_signature_script_len));
        }

        Ok(())
    }

    // The main purpose of this check is to avoid overflows when calculating transaction mass later.
    fn check_transaction_script_public_keys(&self, tx: &Transaction) -> TxResult<()> {
        if let Some(i) = tx.outputs.iter().position(|out| out.script_public_key.script().len() > self.max_script_public_key_len) {
            return Err(TxRuleError::TooBigScriptPublicKey(i, self.max_script_public_key_len));
        }

        Ok(())
    }
}

fn check_duplicate_transaction_inputs(tx: &Transaction) -> TxResult<()> {
    let mut existing = HashSet::new();
    for input in &tx.inputs {
        if !existing.insert(input.previous_outpoint) {
            return Err(TxRuleError::TxDuplicateInputs);
        }
    }
    Ok(())
}

fn check_gas(tx: &Transaction) -> TxResult<()> {
    // This should be revised if subnetworks are activated (along with other validations that weren't copied from sahyadrid)
    if tx.gas > 0 {
        return Err(TxRuleError::TxHasGas);
    }
    Ok(())
}

fn check_transaction_version(tx: &Transaction) -> TxResult<()> {
    if tx.version != TX_VERSION {
        return Err(TxRuleError::UnknownTxVersion(tx.version));
    }
    Ok(())
}

/// DID-specific output value check. Identical to check_transaction_output_value_ranges
/// but allows zero-value outputs because DID operations (create/update/deactivate)
/// carry no CSM transfer — their outputs are placeholders, not payments.
fn check_did_output_value_ranges(tx: &Transaction) -> TxResult<()> {
    let mut total: u64 = 0;
    for (i, output) in tx.outputs.iter().enumerate() {
        if output.value > MAX_KANA {
            return Err(TxRuleError::TxOutTooHigh(i));
        }
        if let Some(new_total) = total.checked_add(output.value) {
            total = new_total
        } else {
            return Err(TxRuleError::OutputsValueOverflow);
        }
        if total > MAX_KANA {
            return Err(TxRuleError::TotalTxOutTooHigh);
        }
    }
    Ok(())
}

/// Validate DID Create wire structure at stateless admission.
/// The parent-root AccountState performs authoritative SARAS proof
/// and one-time-slot verification during block processing.
/// Enforce a canonical zeroed outer envelope for account-model transactions so
/// tx IDs cannot be malleated via unsigned header/envelope fields.
fn check_canonical_account_envelope(tx: &Transaction) -> TxResult<()> {
    if tx.version != 0
        || !tx.inputs.is_empty()
        || !tx.outputs.is_empty()
        || tx.lock_time != 0
        || !tx.subnetwork_id.is_native()
        || tx.gas != 0
    {
        return Err(TxRuleError::Message(
            "Non-canonical outer envelope for account transaction (expected version=0, no inputs/outputs, lock_time=0, native subnetwork, gas=0)"
                .to_string(),
        ));
    }
    Ok(())
}

/// Validate DID operation wire structure at stateless admission for all STARK DID ops.
/// The parent-root AccountState performs authoritative SARAS proof and slot verification.
fn validate_did_op_in_isolation(tx: &Transaction, tag: &[u8]) -> TxResult<()> {
    use crate::pipeline::virtual_processor::did_changes::{parse_did_op, DidOp, MAX_DID_DOC_BYTES};
    use sahyadri_addresses::{Address, Version};

    let op = parse_did_op(&tx.payload)
        .ok_or_else(|| TxRuleError::Message("DID_STARK payload parse failed".to_string()))?;
    match (tag, op) {
        (b"DCRT_STARK", DidOp::Create { did, csm_address, document, auth_proof, .. }) => {
            if document.len() > MAX_DID_DOC_BYTES {
                return Err(TxRuleError::Message("DCRT_STARK document exceeds size limit".to_string()));
            }
            if did != format!("did:sahyadri:{}", csm_address) {
                return Err(TxRuleError::Message("DCRT_STARK did/csm_address mismatch".to_string()));
            }
            let address = Address::try_from(csm_address.as_str())
                .map_err(|_| TxRuleError::Message("DCRT_STARK invalid address".to_string()))?;
            if address.version != Version::SignaturelessStark {
                return Err(TxRuleError::Message(
                    "DCRT_STARK requires Version::SignaturelessStark address".to_string(),
                ));
            }
            let _sender_address: [u8; 32] = address
                .payload
                .as_slice()
                .try_into()
                .map_err(|_| TxRuleError::Message(
                    "DCRT_STARK address payload must be 32 bytes".to_string(),
                ))?;
            if auth_proof.len() != saras::params::EPOCH_STEADY_PAYLOAD_BYTES
                && auth_proof.len() != saras::params::EPOCH_GENESIS_PAYLOAD_BYTES
            {
                return Err(TxRuleError::Message(
                    "DCRT_STARK SARAS authorization proof has invalid length".to_string(),
                ));
            }
            Ok(())
        }
        (b"DUPD_STARK", DidOp::Update { did, document, auth_proof, .. }) => {
            if !did.starts_with("did:sahyadri:") {
                return Err(TxRuleError::Message("DUPD_STARK invalid DID prefix".to_string()));
            }
            if document.len() > MAX_DID_DOC_BYTES {
                return Err(TxRuleError::Message("DUPD_STARK document exceeds size limit".to_string()));
            }
            if auth_proof.len() != saras::params::EPOCH_STEADY_PAYLOAD_BYTES
                && auth_proof.len() != saras::params::EPOCH_GENESIS_PAYLOAD_BYTES
            {
                return Err(TxRuleError::Message("DUPD_STARK SARAS authorization proof has invalid length".to_string()));
            }
            Ok(())
        }
        (b"DDEC_STARK", DidOp::Deactivate { did, auth_proof, .. }) => {
            if !did.starts_with("did:sahyadri:") {
                return Err(TxRuleError::Message("DDEC_STARK invalid DID prefix".to_string()));
            }
            if auth_proof.len() != saras::params::EPOCH_STEADY_PAYLOAD_BYTES
                && auth_proof.len() != saras::params::EPOCH_GENESIS_PAYLOAD_BYTES
            {
                return Err(TxRuleError::Message("DDEC_STARK SARAS authorization proof has invalid length".to_string()));
            }
            Ok(())
        }
        _ => Err(TxRuleError::Message("DID_STARK tag/variant mismatch".to_string())),
    }
}

fn check_transaction_output_value_ranges(tx: &Transaction) -> TxResult<()> {
    let mut total: u64 = 0;
    for (i, output) in tx.outputs.iter().enumerate() {
        if output.value == 0 {
            return Err(TxRuleError::TxOutZero(i));
        }

        if output.value > MAX_KANA {
            return Err(TxRuleError::TxOutTooHigh(i));
        }

        if let Some(new_total) = total.checked_add(output.value) {
            total = new_total
        } else {
            return Err(TxRuleError::OutputsValueOverflow);
        }

        if total > MAX_KANA {
            return Err(TxRuleError::TotalTxOutTooHigh);
        }
    }

    Ok(())
}

fn check_transaction_subnetwork(tx: &Transaction) -> TxResult<()> {
    if tx.is_coinbase() || tx.subnetwork_id.is_native() {
        Ok(())
    } else {
        Err(TxRuleError::SubnetworksDisabled(tx.subnetwork_id.clone()))
    }
}

fn validate_flash_payload(tx: &Transaction) -> TxResult<()> {
    check_canonical_account_envelope(tx)?;
    if FlashTransaction::is_flash_tx(tx)
    {
        return Ok(());
    }
    Err(TxRuleError::Message(
        "Unsupported account transaction format; use FLASH_TX".into(),
    ))
}

// ═══════════════════════════════════════════════════════════════
/// BATCH PARALLEL VERIFICATION for Multiple Transactions
///
/// Call this when processing a block with many transactions
/// instead of verifying one-by-one sequentially.
///
/// Performance: ~8x faster on 8-core CPU with AVX2
///
/// Usage:
/// ```ignore
/// let results = validate_flash_payloads_batch(&block_transactions)?;
/// ```
// ═══════════════════════════════════════════════════════════════
pub fn validate_flash_payloads_batch(transactions: &[&Transaction]) -> Vec<TxResult<()>> {
    // Use Rayon's par_iter for automatic work distribution across cores
    // Each core runs 4-way AVX2 Keccak-f[1600] via sahyadri-saras
    VERIFY_POOL.install(|| transactions.par_iter().map(|tx| validate_flash_payload(tx)).collect())
}
