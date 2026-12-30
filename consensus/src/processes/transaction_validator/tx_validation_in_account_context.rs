use super::{
    TransactionValidator,
    errors::{TxResult, TxRuleError},
};
use crate::model::stores::account_store::AccountStoreReader;
use sahyadri_consensus_core::tx::FlashTransaction;
use sahyadri_consensus_core::tx::VerifiableTransaction;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TxValidationFlags {
    Full,
    SkipScriptChecks,
    SkipMassCheck,
}

/// Minimum fee (0.00001 CSM) and maximum gas (10 CSM) in kana.
#[cfg(test)]
pub(crate) const MIN_FEE_KANA: u64 = 1000;
#[cfg(test)]
pub(crate) const MAX_GAS_KANA: u64 = 1_000_000_000;

/// Test-only fee/overflow arithmetic helper. Returns `(total_out, total_required)`.
/// Order matters (errors are consensus-visible): outputs overflow, then gas bounds, then out+gas overflow.
#[cfg(test)]
pub(crate) fn check_gas_and_required(mut outputs: impl Iterator<Item = u64>, gas: u64) -> TxResult<(u64, u64)> {
    let total_out: u64 = outputs.try_fold(0u64, |acc, v| acc.checked_add(v)).ok_or(TxRuleError::OutputsValueOverflow)?;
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
        _flags: TxValidationFlags,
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
            if payload.starts_with(b"FLASH_TX") {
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

        // Sahyadri account transfers use canonical FlashTransaction.
        // The old pubkey/nonce/signature AccountTx format is unsupported.
        Err(TxRuleError::Message(
            "Unsupported transaction type; use FLASH_TX or a DID operation".into(),
        ))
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
    /// 4. Authorization (SARAS-256-W16)
    /// 5. Balance (state read + compare)
    /// Validate a pure signatureless FlashTransaction.
    /// Check order (cheap -> expensive):
    /// 1. Expiry DAA score
    /// 2. Minimum fee
    /// 3. Non-empty STARK auth proof
    /// 4. Account lookup & bounded replay window
    /// 5. Balance sufficiency
    /// 6. Plonky3 STARK preimage & tx-binding verification (last)

    pub(crate) fn saras_net_id(&self) -> u32 {
        use saras::hash_suite::{HashSuite, Shake256Suite};
        let mut out = [0u8; 4];
        Shake256Suite.xof(b"SARAS_NET_ID", &[self.stark_flash_network_domain.as_bytes()], &mut out);
        u32::from_le_bytes(out)
    }

    pub fn validate_saras_flash_transaction(&self, tx: &FlashTransaction, current_daa_score: u64) -> TxResult<()> {
        if current_daa_score > tx.expiry_daa_score {
            return Err(TxRuleError::Message(format!(
                "Flash/SARAS expired: current_daa={} > expiry={}",
                current_daa_score, tx.expiry_daa_score
            )));
        }

        const MIN_FEE_KANA: u64 = 1000;
        if tx.fee < MIN_FEE_KANA {
            return Err(TxRuleError::ZeroFee);
        }

        if tx.auth_payload.is_empty() {
            return Err(TxRuleError::Message("Flash/SARAS missing SARAS authorization payload".into()));
        }

        let sender_spk = crate::pipeline::virtual_processor::flash_tx::flash_addr_to_spk(&tx.sender_addr);
        let account_state = self.account_store.get(&sender_spk).map_err(|_| TxRuleError::Unknown)?;

        let slots = saras::params::EPOCH_SLOTS as u64;
        let epoch = tx.state_index / slots;
        let slot = (tx.state_index % slots) as u8;
        if epoch != account_state.saras_index {
            return Err(TxRuleError::Message(format!(
                "Flash/SARAS epoch mismatch: tx_epoch={}, expected_epoch={}",
                epoch, account_state.saras_index
            )));
        }
        if (account_state.saras_used_bitmap & (1u64 << slot)) != 0 {
            return Err(TxRuleError::Message(format!(
                "Flash/SARAS slot already used: epoch={}, slot={}",
                epoch, slot
            )));
        }

        let total_required = tx.amount.checked_add(tx.fee).ok_or(TxRuleError::InputAmountOverflow)?;
        let spendable = account_state.spendable_balance(current_daa_score);
        if spendable < total_required {
            return Err(TxRuleError::SpendTooHigh(tx.amount, spendable));
        }

        let payload = saras::epoch::SarasEpochPayload::from_bytes(&tx.auth_payload, epoch == 0)
            .map_err(|e| TxRuleError::Message(format!("Flash/SARAS invalid epoch payload encoding: {:?}", e)))?;
        if payload.epoch != epoch || payload.slot != slot {
            return Err(TxRuleError::Message("Flash/SARAS payload (epoch, slot) does not match state_index".into()));
        }

        let epoch_state = saras::epoch::AccountEpochState {
            epoch: account_state.saras_index,
            epoch_root: account_state.saras_commitment,
            used_bitmap: account_state.saras_used_bitmap,
        };
        let signing_bytes = tx.signing_bytes(self.stark_flash_network_domain.as_bytes());
        saras::epoch::verify_epoch(
            &saras::hash_suite::Shake256Suite,
            self.saras_net_id(),
            saras::params::ActionDomain::PaymentTx,
            &tx.sender_addr,
            &epoch_state,
            &signing_bytes,
            &payload,
        )
        .map_err(|e| TxRuleError::Message(format!("Flash/SARAS epoch verification FAILED: {:?}", e)))?;

        Ok(())
    }

    pub fn filter_saras_flash_deterministic(
        &self,
        txs: &[FlashTransaction],
        block_daa_score: u64,
    ) -> TxResult<Vec<FlashTransaction>> {
        use std::collections::HashMap;

        if txs.is_empty() {
            return Ok(Vec::new());
        }

        const MIN_FEE_KANA: u64 = 1000;
        let net_id = self.saras_net_id();
        let hasher = saras::hash_suite::Shake256Suite;
        let slots = saras::params::EPOCH_SLOTS as u64;
        let mut ratchet: HashMap<[u8; 32], saras::epoch::AccountEpochState> = HashMap::new();
        let mut eligible = Vec::with_capacity(txs.len());

        for tx in txs {
            if block_daa_score > tx.expiry_daa_score {
                continue;
            }
            if tx.fee < MIN_FEE_KANA {
                return Err(TxRuleError::ZeroFee);
            }
            if tx.auth_payload.is_empty() {
                return Err(TxRuleError::Message("Flash/SARAS missing SARAS authorization payload".into()));
            }

            let cur_state = match ratchet.get(&tx.sender_addr) {
                Some(state) => *state,
                None => {
                    let spk = crate::pipeline::virtual_processor::flash_tx::flash_addr_to_spk(&tx.sender_addr);
                    let st = self.account_store.get(&spk).map_err(|_| TxRuleError::Unknown)?;
                    let entry = saras::epoch::AccountEpochState {
                        epoch: st.saras_index,
                        epoch_root: st.saras_commitment,
                        used_bitmap: st.saras_used_bitmap,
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

            let payload = saras::epoch::SarasEpochPayload::from_bytes(&tx.auth_payload, epoch == 0)
                .map_err(|e| TxRuleError::Message(format!("Flash/SARAS invalid epoch payload encoding: {:?}", e)))?;
            if payload.epoch != epoch || payload.slot != slot {
                return Err(TxRuleError::Message("Flash/SARAS payload (epoch, slot) mismatch".into()));
            }

            let signing_bytes = tx.signing_bytes(self.stark_flash_network_domain.as_bytes());
            let next_state = saras::epoch::verify_epoch(
                &hasher,
                net_id,
                saras::params::ActionDomain::PaymentTx,
                &tx.sender_addr,
                &cur_state,
                &signing_bytes,
                &payload,
            )
            .map_err(|e| TxRuleError::Message(format!("Flash/SARAS epoch verification FAILED: {:?}", e)))?;

            ratchet.insert(tx.sender_addr, next_state);
            eligible.push(tx.clone());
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
        assert!(matches!(run(&[u64::MAX / 2 + 1, u64::MAX / 2 + 1], MIN_FEE_KANA), Err(TxRuleError::OutputsValueOverflow)));
    }

    #[test]
    fn outputs_plus_gas_overflow_rejected() {
        assert!(matches!(run(&[u64::MAX], MIN_FEE_KANA), Err(TxRuleError::InputAmountOverflow)));
        assert!(matches!(run(&[u64::MAX - MIN_FEE_KANA + 1], MIN_FEE_KANA), Err(TxRuleError::InputAmountOverflow)));
        assert_eq!(run(&[u64::MAX - MIN_FEE_KANA], MIN_FEE_KANA).unwrap().1, u64::MAX);
    }
}
