use crate::constants::{MAX_KANA, TX_VERSION};
use sahyadri_consensus_core::tx::Transaction;
use std::collections::HashSet;

use super::{
    TransactionValidator,
    errors::{TxResult, TxRuleError},
};
use sahyadri_dilithium::{DilithiumKeyPair, DilithiumSignature, PUBKEY_SIZE, SAHYADRI_MODE, SIG_SIZE};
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
        // - `verify_account_tx_signature` expects account-tx payload layout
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

        if tx.payload.len() >= 4 {
            let p = &tx.payload[..4];
            if p == b"DCRT" || p == b"DUPD" || p == b"DDEC" {
                // DID operations: enforce output value-range checks but allow
                // zero-value outputs (DID ops carry no CSM transfer).
                check_did_output_value_ranges(tx)?;

                // DCRT (DID Create): verify the embedded ML-DSA-65 signature
                // at mempool admission. The public key is self-contained in
                // the payload, so no store lookup is needed.
                // DUPD/DDEC signatures are verified in the virtual processor
                // (requires DID store lookup for the registered public key).
                if p == b"DCRT" {
                    verify_did_create_signature(tx)?;
                }
                return Ok(());
            }
        }
        // ─────────────────────────────────

        // SAHYADRI ACCOUNT MODEL: Verify signature for account transactions
        // Payload: [sender_pubkey:PUBKEY_SIZE][nonce:8][signature:SIG_SIZE]
        if tx.inputs.is_empty() && !tx.payload.is_empty() && !tx.is_coinbase() {
            // account-tx path disabled.
            //
            // The legacy upstream account-tx path parsed a signed nonce but
            // never compared it against stored per-account state
            // (AccountState has no sequence counter; get_last_tx_id is a
            // permanent stub). Any confirmed payment could be re-included
            // in a later parallel block until the sender's balance drained
            // — consensus double-spend.
            //
            // Fix chosen: reject, do not re-implement. Ethereum-style
            // monotonic nonces force serial sequencing and would break
            // parallel flash UX. Sahyadri's replay protection is nonce-less:
            // FLASH_V1 → flash_id = sha3(domain||pubkey||recipient
            // ||amount||fee||expiry||salt); 16-byte random
            // salt + expiry window + recent_flashes ring.
            // DCRT/DUPD/DDEC → crest model; DID state root in header
            // commitment, per-op signature, monotonic version.
            // Account-tx had neither and cannot be repaired without
            // reintroducing sequencing.
            //
            // FLASH_V1 continues through verify_account_tx_signature (which
            // bypasses it). DID ops are already handled above this block.
            if !(tx.payload.len() >= 9 && &tx.payload[..9] == b"SALHER_TX") && !(tx.payload.len() >= 8 && &tx.payload[..8] == b"FLASH_V1") {
                return Err(TxRuleError::Message(
                    "Account transactions disabled: use FLASH_V1 (flash tx) or \
                     DCRT/DUPD/DDEC (DID ops). The legacy nonce-based \
                     account-tx path is not accepted."
                        .into(),
                ));
            }
            check_transaction_output_value_ranges(tx)?;
            verify_account_tx_signature(tx)?;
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

/// Verifies the ML-DSA-65 signature on a DCRT (DID Create) transaction at
/// mempool admission. The public key is embedded in the payload, so no
/// consensus store lookup is needed. This prevents invalid-signature DID
/// ops from being relayed and mined, saving CPU on double verification.
fn verify_did_create_signature(tx: &Transaction) -> TxResult<()> {
<<<<<<< Updated upstream
    use sahyadri_dilithium::{DilithiumKeyPair, DilithiumSignature, SAHYADRI_MODE};
    use crate::pipeline::virtual_processor::did_changes::parse_did_op;
=======
    use crate::pipeline::virtual_processor::did_changes::{DidOp, did_stark_challenge_hash, parse_did_op, salher_did_net_id, verify_did_salher_epoch_proof};
    use sahyadri_addresses::{Address, Version};
>>>>>>> Stashed changes

    // ML-DSA-65 signature size is 3309 bytes.
    const SIG_SIZE: usize = 3309;

    let payload = &tx.payload;
    if payload.len() < 4 + SIG_SIZE {
        return Err(TxRuleError::Message("DCRT payload too short for signature".to_string()));
    }

    // Parse the DID op to extract the embedded public key and signature.
    let op = match parse_did_op(payload, SIG_SIZE) {
        Some(o) => o,
        None => return Err(TxRuleError::Message("DCRT payload parse failed".to_string())),
    };

    match op {
<<<<<<< Updated upstream
        crate::pipeline::virtual_processor::did_changes::DidOp::Create { pubkey, sig, .. } => {
            // The signed message is the payload body (everything except the signature).
            let body = &payload[..payload.len() - SIG_SIZE];
            let dilithium_sig = DilithiumSignature::from_slice(&sig);
            if !DilithiumKeyPair::verify(&pubkey, &dilithium_sig, body, b"sahyadri-did", SAHYADRI_MODE) {
                return Err(TxRuleError::Message("DCRT signature verification failed".to_string()));
=======
        DidOp::Create { did, csm_address, document, timestamp, auth_proof } => {
            if did != format!("did:sahyadri:{}", csm_address) {
                return Err(TxRuleError::Message("DCRT_STARK did/csm_address mismatch".to_string()));
            }
            let addr = Address::try_from(csm_address.as_str())
                .map_err(|_| TxRuleError::Message("DCRT_STARK invalid csm_address".to_string()))?;
            if addr.version != Version::SignaturelessStark {
                return Err(TxRuleError::Message("DCRT_STARK requires Version::SignaturelessStark address".to_string()));
            }
            let sender_addr: [u8; 32] = addr
                .payload
                .as_slice()
                .try_into()
                .map_err(|_| TxRuleError::Message("DCRT_STARK address payload must be 32 bytes".to_string()))?;
            let challenge = did_stark_challenge_hash("did:create", &did, &csm_address, &document, 1, timestamp);
            let net_id = salher_did_net_id(addr.prefix);
            if verify_did_salher_epoch_proof(net_id, &sender_addr, &salher::epoch::AccountEpochState::genesis(), &challenge, &auth_proof).is_none() {
                return Err(TxRuleError::Message("DCRT SALHER proof verification failed".to_string()));
>>>>>>> Stashed changes
            }
            Ok(())
        }
        _ => Ok(()), // Not a Create op — should not reach here.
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

const ACCOUNT_TX_MIN_PAYLOAD: usize = PUBKEY_SIZE + 8 + SIG_SIZE;

fn verify_account_tx_signature(tx: &Transaction) -> TxResult<()> {
    // ──── SAHYADRI FLASH TX BYPASS ────
    // FlashTransactions use the FLASH_V1 magic prefix and are validated
    // separately via `validate_flash_transaction` / `validate_flash_batch`
    // inside the virtual processor. Skip the classical account-tx signature
    // check here so they can flow through the mempool.
    if tx.payload.len() >= 8 && &tx.payload[..8] == b"FLASH_V1" {
<<<<<<< Updated upstream
        // Flash txs: isolation has no account-store access, so signature,
        // expiry, replay, and balance checks are deferred to
        // validate_flash_batch (mempool + block-verify paths). audit
        // requires those checks to be enforced — they are, at both gates.
=======
        return Err(TxRuleError::Message("Legacy Dilithium FLASH_V1 is deactivated; use signatureless FLASH_STARK".into()));
    }
    if tx.payload.len() >= 9 && &tx.payload[..9] == b"SALHER_TX" {
>>>>>>> Stashed changes
        return Ok(());
    }
    if tx.payload.len() >= 11 && &tx.payload[..11] == b"FLASH_STARK" {
        return Err(TxRuleError::Message("Legacy FLASH_STARK is deactivated; use SALHER_TX".into()));
    }
    // ──────────────────────────────────

    if tx.payload.len() < ACCOUNT_TX_MIN_PAYLOAD {
        return Err(TxRuleError::Message(format!(
            "Account tx payload too small: {} bytes, minimum {}",
            tx.payload.len(),
            ACCOUNT_TX_MIN_PAYLOAD
        )));
    }
    let sig_start = tx.payload.len() - SIG_SIZE;
    let nonce_start = sig_start - 8;
    let sender_pubkey = &tx.payload[..nonce_start];
    let sig_bytes = &tx.payload[sig_start..];
    if sender_pubkey.len() != PUBKEY_SIZE {
        return Err(TxRuleError::Message(format!(
            "Account tx sender pubkey invalid: {} bytes, expected {}",
            sender_pubkey.len(),
            PUBKEY_SIZE
        )));
    }
    let signable_payload = &tx.payload[..sig_start];
    
    let sighash = tx.compute_account_tx_sighash(signable_payload, b"sahyadri");
    
    let sig = DilithiumSignature::from_slice(sig_bytes);
    let valid = DilithiumKeyPair::verify(sender_pubkey, &sig, &sighash, b"", SAHYADRI_MODE);
    if !valid {
        return Err(TxRuleError::Message("Account tx Dilithium3 signature verification FAILED".to_string()));
    }
    Ok(())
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
/// let results = verify_account_tx_signatures_batch(&block_transactions)?;
/// ```
// ═══════════════════════════════════════════════════════════════
pub fn verify_account_tx_signatures_batch(
    transactions: &[&Transaction],
) -> Vec<TxResult<()>> {
    
    // Use Rayon's par_iter for automatic work distribution across cores
    // Each core uses AVX2 internally via dilithium-rs compilation
    VERIFY_POOL.install(|| {
        transactions
            .par_iter()
            .map(|tx| verify_account_tx_signature(tx))
            .collect()
    })
}
