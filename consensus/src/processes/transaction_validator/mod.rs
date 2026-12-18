pub mod errors;
pub mod tx_validation_in_account_context;
pub mod tx_validation_in_header_context;
pub mod tx_validation_in_isolation;

use crate::model::stores::account_store::DbAccountStore;
use std::sync::Arc; // <--- IMPORT BANK

use sahyadri_txscript::{
    SigCacheKey,
    caches::{Cache, TxScriptCacheCounters},
};

#[derive(Clone)]
pub struct TransactionValidator {
    max_tx_inputs: usize,
    max_tx_outputs: usize,
    max_signature_script_len: usize,
    max_script_public_key_len: usize,
    coinbase_payload_script_public_key_max_len: u8,
    /// Coinbase maturity window in blocks. Configured but not yet enforced
    /// in the account model — enforcing it requires tracking unmaturred rewards
    /// per account (pending_rewards field on AccountState).
    coinbase_maturity: u64,
    sig_cache: Cache<SigCacheKey, bool>,

    pub account_store: Arc<DbAccountStore>,
    /// Canonical network-specific domain used for StarkFlash authorization hashes.
    stark_flash_network_domain: String,
}

impl TransactionValidator {
    pub fn new(
        max_tx_inputs: usize,
        max_tx_outputs: usize,
        max_signature_script_len: usize,
        max_script_public_key_len: usize,
        coinbase_payload_script_public_key_max_len: u8,
        coinbase_maturity: u64,
        counters: Arc<TxScriptCacheCounters>,
        account_store: Arc<DbAccountStore>, // <--- REQUIRED IT IN THE CONSTRUCTOR
        stark_flash_network_domain: String,
    ) -> Self {
        Self {
            max_tx_inputs,
            max_tx_outputs,
            max_signature_script_len,
            max_script_public_key_len,
            coinbase_payload_script_public_key_max_len,
            coinbase_maturity,
            sig_cache: Cache::with_counters(10_000, counters),
            account_store, // <--- SAVED IT
            stark_flash_network_domain,
        }
    }

    pub fn new_for_tests(
        max_tx_inputs: usize,
        max_tx_outputs: usize,
        max_signature_script_len: usize,
        max_script_public_key_len: usize,
        coinbase_payload_script_public_key_max_len: u8,
        coinbase_maturity: u64,
        counters: Arc<TxScriptCacheCounters>,
        account_store: Arc<DbAccountStore>, // <--- REQUIRED IT HERE TOO
    ) -> Self {
        Self {
            max_tx_inputs,
            max_tx_outputs,
            max_signature_script_len,
            max_script_public_key_len,
            coinbase_payload_script_public_key_max_len,
            coinbase_maturity,
            sig_cache: Cache::with_counters(10_000, counters),
            account_store, // <--- SAVED IT
            stark_flash_network_domain: "sahyadri-mainnet".to_string(),
        }
    }
}

impl TransactionValidator {
    pub(crate) fn saras_network_domain(&self) -> &[u8] {
        self.stark_flash_network_domain.as_bytes()
    }

    /// Returns the configured coinbase maturity window in blocks.
    /// Maturity enforcement is not yet implemented in the account model.
    /// Full remediation requires tracking unmaturred rewards per account.
    pub fn coinbase_maturity(&self) -> u64 {
        self.coinbase_maturity
    }
}
