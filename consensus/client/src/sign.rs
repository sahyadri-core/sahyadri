//!
//! Legacy UTXO transaction signing stubs (removed in favor of SARAS-256-W16 Flash Transactions).
//!

use crate::transaction::Transaction;

pub enum Signed<'a> {
    Fully(&'a Transaction),
    Partially(&'a Transaction),
}

impl<'a> Signed<'a> {
    pub fn unwrap(self) -> &'a Transaction {
        match self {
            Signed::Fully(tx) => tx,
            Signed::Partially(tx) => tx,
        }
    }
}

#[allow(clippy::result_large_err)]
pub fn sign_with_multiple_v3<'a>(_tx: &'a Transaction, _seeds: &[[u8; 32]]) -> crate::result::Result<Signed<'a>> {
    Err(crate::imports::Error::Custom(
        "Legacy Dilithium signing is removed; use SARAS-256-W16 Flash Transactions".to_string(),
    ))
}
