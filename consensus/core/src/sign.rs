use crate::{
    hashing::sighash_type::SigHashType,
    tx::{SignableTransaction, VerifiableTransaction},
};
use thiserror::Error;

#[derive(Error, Debug, Clone)]
pub enum Error {
    #[error("{0}")]
    Message(String),
    #[error("The transaction is partially signed")]
    PartiallySigned,
    #[error("The transaction is fully signed")]
    FullySigned,
}

pub enum Signed {
    Fully(SignableTransaction),
    Partially(SignableTransaction),
}

impl Signed {
    pub fn fully_signed(self) -> std::result::Result<SignableTransaction, Error> {
        match self {
            Signed::Fully(tx) => Ok(tx),
            Signed::Partially(_) => Err(Error::PartiallySigned),
        }
    }
    #[allow(clippy::result_large_err)]
    pub fn try_fully_signed(self) -> std::result::Result<SignableTransaction, SignableTransaction> {
        match self {
            Signed::Fully(tx) => Ok(tx),
            Signed::Partially(tx) => Err(tx),
        }
    }
    pub fn partially_signed(self) -> std::result::Result<SignableTransaction, Error> {
        match self {
            Signed::Fully(_) => Err(Error::FullySigned),
            Signed::Partially(tx) => Ok(tx),
        }
    }
    #[allow(clippy::result_large_err)]
    pub fn try_partially_signed(self) -> std::result::Result<SignableTransaction, SignableTransaction> {
        match self {
            Signed::Fully(tx) => Err(tx),
            Signed::Partially(tx) => Ok(tx),
        }
    }
    pub fn unwrap(self) -> SignableTransaction {
        match self {
            Signed::Fully(tx) => tx,
            Signed::Partially(tx) => tx,
        }
    }
}

/// Legacy UTXO signing has been removed; Sahyadri uses SARAS-256-W16 Flash Transactions.
pub fn sign(signable_tx: SignableTransaction, _seed: &[u8; 32]) -> SignableTransaction {
    signable_tx
}

/// Legacy UTXO signing has been removed; Sahyadri uses SARAS-256-W16 Flash Transactions.
pub fn sign_with_multiple(mutable_tx: SignableTransaction, _seeds: Vec<&[u8; 32]>) -> SignableTransaction {
    mutable_tx
}

/// Legacy UTXO signing has been removed; Sahyadri uses SARAS-256-W16 Flash Transactions.
#[allow(clippy::result_large_err)]
pub fn sign_with_multiple_v2(mutable_tx: SignableTransaction, _seeds: &[&[u8; 32]]) -> Signed {
    Signed::Partially(mutable_tx)
}

/// Legacy UTXO signing has been removed; Sahyadri uses SARAS-256-W16 Flash Transactions.
pub fn sign_input(_tx: &impl VerifiableTransaction, _input_index: usize, _seed: &[u8; 32], _hash_type: SigHashType) -> Vec<u8> {
    Vec::new()
}

/// Legacy UTXO signature verification is disabled; Sahyadri uses SARAS-256-W16 Flash Transactions.
pub fn verify(_tx: &impl VerifiableTransaction) -> Result<(), Error> {
    Err(Error::Message("Legacy UTXO signature verification is removed; use SARAS-256-W16 Flash Transactions".into()))
}
