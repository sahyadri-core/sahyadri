use crate::mempool::{Mempool, errors::RuleResult, model::pool::Pool};
use sahyadri_consensus_core::{
    api::{
        ConsensusApi,
        args::{TransactionValidationArgs, TransactionValidationBatchArgs},
    },
    constants::UNACCEPTED_DAA_SCORE,
    tx::{MutableTransaction, RegistryUnit},
};
use sahyadri_mining_errors::mempool::RuleError;

impl Mempool {
    pub(crate) fn populate_mempool_entries(&self, transaction: &mut MutableTransaction) {
        for (i, input) in transaction.tx.inputs.iter().enumerate() {
            if let Some(parent) = self.transaction_pool.get(&input.previous_outpoint.transaction_id) {
                let output = &parent.mtx.tx.outputs[input.previous_outpoint.index as usize];
                transaction.entries[i] =
                    Some(RegistryUnit::new(output.value, output.script_public_key.clone(), UNACCEPTED_DAA_SCORE, false));
            }
        }
    }
}

pub(crate) fn validate_mempool_transaction(
    consensus: &dyn ConsensusApi,
    transaction: &mut MutableTransaction,
    args: &TransactionValidationArgs,
) -> RuleResult<()> {
    Ok(consensus.validate_mempool_transaction(transaction, args)?)
}

pub(crate) fn validate_mempool_transactions_in_parallel(
    consensus: &dyn ConsensusApi,
    transactions: &mut [MutableTransaction],
    args: &TransactionValidationBatchArgs,
) -> Vec<RuleResult<()>> {
    consensus.validate_mempool_transactions_in_parallel(transactions, args).into_iter().map(|x| x.map_err(RuleError::from)).collect()
}

pub(crate) fn populate_mempool_transactions_in_parallel(
    consensus: &dyn ConsensusApi,
    transactions: &mut [MutableTransaction],
) -> Vec<RuleResult<()>> {
    consensus.populate_mempool_transactions_in_parallel(transactions).into_iter().map(|x| x.map_err(RuleError::from)).collect()
}

/// Populate fee and mass fields for canonical account-model Flash transactions.
pub(crate) fn populate_flash_tx_fields(transaction: &mut MutableTransaction) {
    let payload = &transaction.tx.payload;
    // FLASH_TX: magic[8], version[2], sender[32], recipient[32], amount[8],
    // fee[8], state_index[8], expiry[8], auth_len[4], auth_payload.
    if payload.len() < 110 || !payload.starts_with(b"FLASH_TX") {
        return;
    }
    let fee_bytes: [u8; 8] = match payload.get(82..90).and_then(|b| b.try_into().ok()) {
        Some(value) => value,
        None => return,
    };
    let auth_len_bytes: [u8; 4] = match payload.get(106..110).and_then(|b| b.try_into().ok()) {
        Some(value) => value,
        None => return,
    };
    let auth_len = u32::from_le_bytes(auth_len_bytes) as usize;
    if 110usize.checked_add(auth_len) != Some(payload.len()) {
        return;
    }
    let fee = u64::from_le_bytes(fee_bytes);
    transaction.calculated_fee = Some(fee);
    let approx_mass = 1000u64 + payload.len() as u64;
    transaction.calculated_non_contextual_masses =
        Some(sahyadri_consensus_core::mass::NonContextualMasses {
            compute_mass: approx_mass,
            transient_mass: approx_mass,
        });
}
