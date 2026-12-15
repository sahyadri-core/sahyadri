use super::{
    TransactionValidator,
    errors::{TxResult, TxRuleError},
};
use crate::model::stores::account_store::AccountStoreReader;
<<<<<<< Updated upstream
=======
use sahyadri_consensus_core::tx::{FlashTransaction, SalherTransaction};
>>>>>>> Stashed changes
use sahyadri_consensus_core::tx::{ScriptPublicKey, VerifiableTransaction};
use sahyadri_dilithium::{DilithiumKeyPair, DilithiumSignature, PUBKEY_SIZE, SAHYADRI_MODE, SIG_SIZE};
use sahyadri_consensus_core::tx::FlashTransaction;

/// Convert sender pubkey (1952 bytes) to P2PKH script.
/// Matches SDK's pubkeyToAddress: sha3(pubkey)[..20] with 0x14/0xac wrapper.
fn pubkey_to_p2pkh_spk(pubkey: &[u8]) -> ScriptPublicKey {
    use sha3::{Digest, Sha3_256};
    let mut hasher = Sha3_256::new();
    hasher.update(pubkey);
    let hash = hasher.finalize();
    let hash20 = &hash[..20];

    let mut script = Vec::with_capacity(22);
    script.push(0x14);
    script.extend_from_slice(hash20);
    script.push(0xac);

    ScriptPublicKey::new(0, script.into())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TxValidationFlags {
    Full,
    SkipScriptChecks,
    SkipMassCheck,
}

/// Minimum fee (0.00001 CSM) and maximum gas (10 CSM) in kana.
pub(crate) const MIN_FEE_KANA: u64 = 1000;
pub(crate) const MAX_GAS_KANA: u64 = 1_000_000_000;

/// Pure fee/overflow rules for account txs. Returns `(total_out, total_required)`.
/// Order matters (errors are consensus-visible): outputs overflow, then gas bounds, then out+gas overflow.
pub(crate) fn check_gas_and_required(mut outputs: impl Iterator<Item = u64>, gas: u64) -> TxResult<(u64, u64)> {
    let total_out: u64 = outputs
        .try_fold(0u64, |acc, v| acc.checked_add(v))
        .ok_or(TxRuleError::OutputsValueOverflow)?;
    if gas < MIN_FEE_KANA {
        return Err(TxRuleError::ZeroFee);
    }
    if gas > MAX_GAS_KANA {
        return Err(TxRuleError::Message("gas exceeds maximum".to_string()));
    }
    let total_required = total_out.checked_add(gas).ok_or(TxRuleError::InputAmountOverflow)?;
    Ok((total_out, total_required))
}

impl TransactionValidator {
    pub fn validate_populated_transaction_and_get_fee(
        &self,
        tx: &impl VerifiableTransaction,
        _pov_daa_score: u64,
        flags: TxValidationFlags,
        _mass_and_feerate_threshold: Option<(u64, f64)>,
    ) -> TxResult<u64> {
        if tx.is_coinbase() {
            return Ok(0);
        }

        // ──── FLASH TX GAS ────
        // Flash txs are nonce-less and carry their own fee (validated in
        // validate_flash_batch). Account-context gas does not apply.
        {
            let payload = &tx.tx().payload;
            if payload.len() >= 8 && &payload[..8] == b"FLASH_V1" {
                return Ok(0);
            }
        }

        // ──── DID TX BYPASS ────
        // DID operations (create/update/deactivate) use 0-value outputs and
        // do not go through account-tx nonce validation. Signature verification
        // happens in the processor (DCRT/DUPD/DDEC handlers).
        {
            let payload = &tx.tx().payload;
            if payload.len() >= 4 {
                let p = &payload[..4];
                if p == b"DCRT" || p == b"DUPD" || p == b"DDEC" {
                    return Ok(0);
                }
            }
        }

        let sender_spk = self.extract_sender(tx)?;
        let account_state = self.account_store.get(&sender_spk).map_err(|_| TxRuleError::Unknown)?;

        let gas = tx.tx().gas;
        // Fee/overflow rules live in a pure fn so they are unit-tested (gas_rules_tests).
        let (total_out, total_required) = check_gas_and_required(tx.outputs().iter().map(|o| o.value), gas)?;

        if account_state.balance < total_required {
            return Err(TxRuleError::SpendTooHigh(total_out, account_state.balance));
        }

        if flags == TxValidationFlags::Full {
            self.check_scripts(tx)?;
        }

        Ok(gas)
    }

    fn extract_sender(&self, tx: &impl VerifiableTransaction) -> TxResult<ScriptPublicKey> {
        let payload = &tx.tx().payload;
        // Payload layout: [sender_pubkey:PUBKEY_SIZE][nonce:8][signature:SIG_SIZE]
        // Nonce field kept for wire compatibility but its value is ignored.
        if payload.len() < PUBKEY_SIZE + 8 + SIG_SIZE {
            return Err(TxRuleError::InvalidPayload);
        }
        let sig_start = payload.len() - SIG_SIZE;
        let nonce_start = sig_start - 8;
        let sender_pubkey = &payload[..nonce_start];
        let sender_spk = pubkey_to_p2pkh_spk(sender_pubkey);
        Ok(sender_spk)
    }

    pub fn check_scripts(&self, tx: &impl VerifiableTransaction) -> TxResult<()> {
        let reused_values = sahyadri_consensus_core::hashing::sighash::SigHashReusedValuesUnsync::new();
        for (i, (input, entry)) in tx.populated_inputs().enumerate() {
            sahyadri_txscript::TxScriptEngine::from_transaction_input(tx, input, i, entry, &reused_values, &self.sig_cache)
                .execute()
                .map_err(|_| TxRuleError::Unknown)?;
        }
        Ok(())
    }

    // ═══════════════════════════════════════════════════════════════
    // SAHYADRI FLASH TRANSACTION (SFT) VALIDATION
    // Order-independent, nonce-less. Cheap checks first.
    // ═══════════════════════════════════════════════════════════════

    /// Validate a FlashTransaction. Check order (cheap → expensive):
    /// 1. Expiry (u64 compare — fail fast)
    /// 2. Fee minimum
    /// 3. Replay (bounded `recent_flashes` lookup)
    /// 4. Signature (ML-DSA-65 — CPU heavy)
    /// 5. Balance (state read + compare)
<<<<<<< Updated upstream
    pub fn validate_flash_transaction(
        &self,
        tx: &FlashTransaction,
        current_daa_score: u64,
    ) -> TxResult<()> {
=======
    /// Validate a pure signatureless StarkFlashTransaction.
    /// Check order (cheap -> expensive):
    /// 1. Expiry DAA score
    /// 2. Minimum fee
    /// 3. Non-empty STARK auth proof
    /// 4. Account lookup & bounded replay window
    /// 5. Balance sufficiency
    /// 6. Plonky3 STARK preimage & tx-binding verification (last)

    fn salher_net_id(&self) -> u32 {
        use salher::hash_suite::{HashSuite, Shake256Suite};
        let mut out = [0u8; 4];
        Shake256Suite.xof(b"SALHER_NET_ID", &[self.stark_flash_network_domain.as_bytes()], &mut out);
        u32::from_le_bytes(out)
    }

    pub fn validate_salher_transaction(&self, tx: &SalherTransaction, current_daa_score: u64) -> TxResult<()> {
        if current_daa_score > tx.expiry_daa_score {
            return Err(TxRuleError::Message(format!(
                "SalherTx expired: current_daa={} > expiry={}",
                current_daa_score, tx.expiry_daa_score
            )));
        }

        const MIN_FEE_KANA: u64 = 1000;
        if tx.fee < MIN_FEE_KANA {
            return Err(TxRuleError::ZeroFee);
        }

        if tx.auth_payload.is_empty() {
            return Err(TxRuleError::Message("SalherTx missing SALHER authorization payload".into()));
        }

        let sender_spk = crate::pipeline::virtual_processor::salher_tx::stark_addr_to_spk(&tx.sender_addr);
        let account_state = self.account_store.get(&sender_spk).map_err(|_| TxRuleError::Unknown)?;

        let slots = salher::params::EPOCH_SLOTS as u64;
        let epoch = tx.state_index / slots;
        let slot = (tx.state_index % slots) as u8;
        if epoch != account_state.salher_index {
            return Err(TxRuleError::Message(format!(
                "SalherTx epoch mismatch: tx_epoch={}, expected_epoch={}",
                epoch, account_state.salher_index
            )));
        }
        if (account_state.salher_used_bitmap & (1u64 << slot)) != 0 {
            return Err(TxRuleError::Message(format!(
                "SalherTx slot already used: epoch={}, slot={}",
                epoch, slot
            )));
        }

        let total_required = tx.amount.checked_add(tx.fee).ok_or(TxRuleError::InputAmountOverflow)?;
        if account_state.balance < total_required {
            return Err(TxRuleError::SpendTooHigh(tx.amount, account_state.balance));
        }

        let payload = salher::epoch::SalherEpochPayload::from_bytes(&tx.auth_payload, epoch == 0)
            .map_err(|e| TxRuleError::Message(format!("SalherTx invalid epoch payload encoding: {:?}", e)))?;
        if payload.epoch != epoch || payload.slot != slot {
            return Err(TxRuleError::Message("SalherTx payload (epoch, slot) does not match state_index".into()));
        }

        let epoch_state = salher::epoch::AccountEpochState {
            epoch: account_state.salher_index,
            epoch_root: account_state.salher_commitment,
            used_bitmap: account_state.salher_used_bitmap,
        };
        let signing_bytes = tx.signing_bytes(self.stark_flash_network_domain.as_bytes());
        salher::epoch::verify_epoch(
            &salher::hash_suite::Shake256Suite,
            self.salher_net_id(),
            salher::params::ActionDomain::PaymentTx,
            &tx.sender_addr,
            &epoch_state,
            &signing_bytes,
            &payload,
        )
        .map_err(|e| TxRuleError::Message(format!("SalherTx epoch verification FAILED: {:?}", e)))?;

        Ok(())
    }

    pub fn filter_salher_deterministic(
        &self,
        txs: &[SalherTransaction],
        block_daa_score: u64,
    ) -> TxResult<Vec<SalherTransaction>> {
        use std::collections::HashMap;

        if txs.is_empty() {
            return Ok(Vec::new());
        }

        const MIN_FEE_KANA: u64 = 1000;
        let net_id = self.salher_net_id();
        let hasher = salher::hash_suite::Shake256Suite;
        let slots = salher::params::EPOCH_SLOTS as u64;
        let mut ratchet: HashMap<[u8; 32], salher::epoch::AccountEpochState> = HashMap::new();
        let mut eligible = Vec::with_capacity(txs.len());

        for tx in txs {
            if block_daa_score > tx.expiry_daa_score {
                continue;
            }
            if tx.fee < MIN_FEE_KANA {
                return Err(TxRuleError::ZeroFee);
            }
            if tx.auth_payload.is_empty() {
                return Err(TxRuleError::Message("SalherTx missing SALHER authorization payload".into()));
            }

            let cur_state = match ratchet.get(&tx.sender_addr) {
                Some(state) => *state,
                None => {
                    let spk = crate::pipeline::virtual_processor::salher_tx::stark_addr_to_spk(&tx.sender_addr);
                    let st = self.account_store.get(&spk).map_err(|_| TxRuleError::Unknown)?;
                    let entry = salher::epoch::AccountEpochState {
                        epoch: st.salher_index,
                        epoch_root: st.salher_commitment,
                        used_bitmap: st.salher_used_bitmap,
                    };
                    ratchet.insert(tx.sender_addr, entry);
                    entry
                }
            };

            let epoch = tx.state_index / slots;
            let slot = (tx.state_index % slots) as u8;
            if epoch != cur_state.epoch || (cur_state.used_bitmap & (1u64 << slot)) != 0 {
                continue;
            }

            let payload = salher::epoch::SalherEpochPayload::from_bytes(&tx.auth_payload, epoch == 0)
                .map_err(|e| TxRuleError::Message(format!("SalherTx invalid epoch payload encoding: {:?}", e)))?;
            if payload.epoch != epoch || payload.slot != slot {
                return Err(TxRuleError::Message("SalherTx payload (epoch, slot) mismatch".into()));
            }

            let signing_bytes = tx.signing_bytes(self.stark_flash_network_domain.as_bytes());
            let next_state = salher::epoch::verify_epoch(
                &hasher,
                net_id,
                salher::params::ActionDomain::PaymentTx,
                &tx.sender_addr,
                &cur_state,
                &signing_bytes,
                &payload,
            )
            .map_err(|e| TxRuleError::Message(format!("SalherTx epoch verification FAILED: {:?}", e)))?;

            ratchet.insert(tx.sender_addr, next_state);
            eligible.push(tx.clone());
        }

        Ok(eligible)
    }

    pub fn validate_flash_transaction(&self, tx: &FlashTransaction, current_daa_score: u64) -> TxResult<()> {
>>>>>>> Stashed changes
        // ── 1. Expiry (cheapest) ──
        if current_daa_score > tx.expiry_daa_score {
            return Err(TxRuleError::Message(format!(
                "FlashTx expired: current_daa={} > expiry={}",
                current_daa_score, tx.expiry_daa_score
            )));
        }

        // ── 2. Fee minimum ──
        const FLASH_MIN_FEE_KANA: u64 = 1000; // 0.00001 CSM
        if tx.fee < FLASH_MIN_FEE_KANA {
            return Err(TxRuleError::ZeroFee);
        }

        // ── 3. Load sender account ──
        let sender_spk = pubkey_to_p2pkh_spk(&tx.pubkey);
        let account_state = self
            .account_store
            .get(&sender_spk)
            .map_err(|_| TxRuleError::Unknown)?;

        // ── 4. Replay check (bounded window) ──
        let flash_id = tx.flash_id();
        if account_state.is_flash_replay(&flash_id) {
            return Err(TxRuleError::Message(format!(
                "FlashTx replay detected: {:?}",
                flash_id
            )));
        }

        // ── 5. Signature verification (expensive, last before balance) ──
        let sig = DilithiumSignature::from_slice(&tx.signature);
        let sighash = tx.sighash(b"sahyadri");
        let is_valid = DilithiumKeyPair::verify(&tx.pubkey, &sig, &sighash, b"", SAHYADRI_MODE);
        if !is_valid {
            return Err(TxRuleError::Message(
                "FlashTx ML-DSA-65 signature verification FAILED".into(),
            ));
        }

        // ── 6. Balance check ──
        let total_required = tx
            .amount
            .checked_add(tx.fee)
            .ok_or(TxRuleError::InputAmountOverflow)?;
        if account_state.balance < total_required {
            return Err(TxRuleError::SpendTooHigh(tx.amount, account_state.balance));
        }

        Ok(())
    }
    
    /// deterministic flash filter for
    /// verify_block_state and commit_virtual_state. Identical inputs (block
    /// header + parent root) MUST produce identical outputs across nodes —
    /// no reads from node-local live account_store.
    ///
    /// Skip (do not reject):
    /// - within-batch duplicate flash_id
    /// - expired (block_daa_score > expiry)
    ///
    /// Reject (whole batch fails):
    /// - fee below FLASH_MIN_FEE_KANA
    /// - invalid ML-DSA-65 signature
    ///
    /// Replay (flash_id already in parent chain state) and per-sender
    /// balance are handled by compute_block_account_changes against
    /// parent_root — deterministic, header-anchored.
    pub fn filter_flash_deterministic(
        &self,
        txs: &[sahyadri_consensus_core::tx::FlashTransaction],
        block_daa_score: u64,
    ) -> TxResult<Vec<sahyadri_consensus_core::tx::FlashTransaction>> {
        use std::collections::HashSet;

        if txs.is_empty() {
            return Ok(Vec::new());
        }

        const FLASH_MIN_FEE_KANA: u64 = 1000;

        let mut seen: HashSet<sahyadri_hashes::Hash> = HashSet::new();
        let mut eligible: Vec<sahyadri_consensus_core::tx::FlashTransaction> =
            Vec::with_capacity(txs.len());

        for tx in txs {
            let id = tx.flash_id();

            if !seen.insert(id) {
                log::debug!("duplicate flash_id in batch, skipping: {:?}", id);
                continue;
            }
            if block_daa_score > tx.expiry_daa_score {
                log::debug!("flash tx expired, skipping: {:?}", id);
                continue;
            }
            if tx.fee < FLASH_MIN_FEE_KANA {
                return Err(TxRuleError::ZeroFee);
            }

            let sig = DilithiumSignature::from_slice(&tx.signature);
            let sighash = tx.sighash(b"sahyadri");
            let is_valid = DilithiumKeyPair::verify(&tx.pubkey, &sig, &sighash, b"", SAHYADRI_MODE);
            if !is_valid {
                return Err(TxRuleError::Message(
                    "FlashTx ML-DSA-65 signature verification FAILED".into(),
                ));
            }

            eligible.push(tx.clone());
        }

        Ok(eligible)
    }

    /// Validate a batch of flash transactions for a block.
    ///
    /// Returns the list of unique, valid flash txs that should be applied.
    ///
    /// Skip rules (do NOT reject the batch):
    /// - **within-batch duplicate**: same `flash_id` twice in one block.
    /// - **expired**: `block_daa_score > tx.expiry_daa_score`.
    /// - **replay**: `flash_id` already present in sender's `recent_flashes`,
    /// which happens when a parallel block in the same mergeset already
    /// applied the same logical flash tx.
    ///
    /// Reject rules (whole batch fails):
    /// - per-sender aggregate debit exceeds sender balance.
    /// - invalid signature, bad fee, or other per-tx rule violation.
    ///
    /// This is critical under mergeset acceptance: parallel blocks can carry
    /// the same flash tx, and rejecting the whole batch on a duplicate would
    /// silently drop every other flash tx from the block.
    pub fn validate_flash_batch(
        &self,
        txs: &[sahyadri_consensus_core::tx::FlashTransaction],
        block_daa_score: u64,
    ) -> TxResult<Vec<sahyadri_consensus_core::tx::FlashTransaction>> {
        use std::collections::{HashMap, HashSet};

        if txs.is_empty() {
            return Ok(Vec::new());
        }

        // ── 1. Filter out skip-cases: within-batch duplicates, expired, replays ──
        let mut seen: HashSet<sahyadri_hashes::Hash> = HashSet::new();
        let mut eligible: Vec<sahyadri_consensus_core::tx::FlashTransaction> = Vec::with_capacity(txs.len());

        for tx in txs {
            let id = tx.flash_id();

            // (a) within-batch duplicate
            if !seen.insert(id) {
                log::debug!("SAHYADRI: duplicate flash_id in batch, skipping: {:?}", id);
                continue;
            }

            // (b) expired
            if block_daa_score > tx.expiry_daa_score {
                log::debug!(
                    "SAHYADRI: flash tx expired (block_daa={} > expiry={}), skipping: {:?}",
                    block_daa_score, tx.expiry_daa_score, id
                );
                continue;
            }

            // (c) already applied by a parallel block in the same mergeset
            let sender_spk = pubkey_to_p2pkh_spk(&tx.pubkey);
            let account = self
                .account_store
                .get(&sender_spk)
                .map_err(|_| TxRuleError::Unknown)?;
            if account.is_flash_replay(&id) {
                log::debug!("SAHYADRI: flash tx already applied by parallel block, skipping: {:?}", id);
                continue;
            }

            eligible.push(tx.clone());
        }

        if eligible.is_empty() {
            return Ok(Vec::new());
        }

        // ── 2. Reserve balance per sender in order; a tx that no longer fits is dropped ──
        let mut remaining: HashMap<ScriptPublicKey, u64> = HashMap::new();
        let mut funded = Vec::with_capacity(eligible.len());
        for tx in eligible {
            let spk = pubkey_to_p2pkh_spk(&tx.pubkey);
            let Some(debit) = tx.amount.checked_add(tx.fee) else { continue };
            if !remaining.contains_key(&spk) {
                let account = self.account_store.get(&spk).map_err(|_| TxRuleError::Unknown)?;
                remaining.insert(spk.clone(), account.balance);
            }
            let left = remaining.get_mut(&spk).unwrap();
            match left.checked_sub(debit) {
                Some(v) => {
                    *left = v;
                    funded.push(tx);
                }
                None => log::debug!("SAHYADRI: flash tx dropped, insufficient balance"),
            }
        }
        let eligible = funded;

        // ── 4. Per-tx validation on eligible: fee, signature, individual balance ──
        // Expiry and replay were already filtered in step 1, so this loop
        // only sees txs that should pass those checks. Any failure here is a
        // genuine rejection (bad signature, insufficient individual balance).
        for tx in &eligible {
            self.validate_flash_transaction(tx, block_daa_score)?;
        }

        Ok(eligible)
    }
}

#[cfg(test)]
mod gas_rules_tests {
    use super::*;

    fn run(outs: &[u64], gas: u64) -> TxResult<(u64, u64)> {
        check_gas_and_required(outs.iter().copied(), gas)
    }

    #[test]
    fn gas_at_bounds_accepted() {
        assert_eq!(run(&[10], MIN_FEE_KANA).unwrap(), (10, 10 + MIN_FEE_KANA));
        assert_eq!(run(&[10], MAX_GAS_KANA).unwrap(), (10, 10 + MAX_GAS_KANA));
    }

    #[test]
    fn gas_below_min_rejected() {
        assert!(matches!(run(&[10], MIN_FEE_KANA - 1), Err(TxRuleError::ZeroFee)));
        assert!(matches!(run(&[10], 0), Err(TxRuleError::ZeroFee)));
    }

    #[test]
    fn gas_above_max_rejected() {
        assert!(matches!(run(&[10], MAX_GAS_KANA + 1), Err(TxRuleError::Message(_))));
        assert!(matches!(run(&[10], u64::MAX), Err(TxRuleError::Message(_))));
    }

    #[test]
    fn outputs_sum_overflow_rejected() {
        assert!(matches!(run(&[u64::MAX, 1], MIN_FEE_KANA), Err(TxRuleError::OutputsValueOverflow)));
        assert!(matches!(
            run(&[u64::MAX / 2 + 1, u64::MAX / 2 + 1], MIN_FEE_KANA),
            Err(TxRuleError::OutputsValueOverflow)
        ));
    }

    #[test]
    fn outputs_plus_gas_overflow_rejected() {
        assert!(matches!(run(&[u64::MAX], MIN_FEE_KANA), Err(TxRuleError::InputAmountOverflow)));
        assert!(matches!(run(&[u64::MAX - MIN_FEE_KANA + 1], MIN_FEE_KANA), Err(TxRuleError::InputAmountOverflow)));
        assert_eq!(run(&[u64::MAX - MIN_FEE_KANA], MIN_FEE_KANA).unwrap().1, u64::MAX);
    }
}
