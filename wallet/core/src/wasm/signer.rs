use crate::imports::*;
use crate::result::Result;
use js_sys::Array;
use sahyadri_consensus_client::{Transaction, sign_with_multiple_v3};
use sahyadri_consensus_core::hashing::wasm::SighashType;
use sahyadri_consensus_core::sign::sign_input;
use sahyadri_consensus_core::tx::PopulatedTransaction;
use sahyadri_consensus_core::{sign::verify};
use sahyadri_hashes::Hash;
use sahyadri_wallet_keys::privatekey::PrivateKey;
use sahyadri_wasm_core::types::HexString;
use serde_wasm_bindgen::from_value;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(extends = js_sys::Array, is_type_of = Array::is_array, typescript_type = "(PrivateKey | HexString | Uint8Array)[]")]
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub type PrivateKeyArrayT;
}

impl TryFrom<PrivateKeyArrayT> for Vec<PrivateKey> {
    type Error = crate::error::Error;
    fn try_from(keys: PrivateKeyArrayT) -> std::result::Result<Self, Self::Error> {
        let mut private_keys: Vec<PrivateKey> = vec![];
        for key in keys.iter() {
            private_keys
                .push(PrivateKey::try_owned_from(key).map_err(|_| Self::Error::Custom("Unable to cast PrivateKey".to_string()))?);
        }

        Ok(private_keys)
    }
}

/// `signTransaction()` is a helper function to sign a transaction using a private key array or a signer array.
/// @category Wallet SDK
#[wasm_bindgen(js_name = "signTransaction")]
pub fn js_sign_transaction(tx: &Transaction, signer: &PrivateKeyArrayT, verify_sig: bool) -> Result<Transaction> {
    if signer.is_array() {
        let mut private_keys: Vec<[u8; 32]> = vec![];
        for key in Array::from(signer).iter() {
            let key = PrivateKey::try_cast_from(&key).map_err(|_| Error::Custom("Unable to cast PrivateKey".to_string()))?;
            private_keys.push(*key.as_ref().seed_bytes());
        }

        let tx = sign_transaction(tx, &private_keys, verify_sig).map_err(|err| Error::Custom(format!("Unable to sign: {err:?}")))?;
        private_keys.zeroize();
        Ok(tx.clone())
    } else {
        Err(Error::custom("signTransaction() requires an array of signatures"))
    }
}

fn sign_transaction<'a>(tx: &'a Transaction, private_keys: &[[u8; 32]], verify_sig: bool) -> Result<&'a Transaction> {
    let tx = sign(tx, private_keys)?;
    if verify_sig {
        let (cctx, registry_units) = tx.tx_and_registry_units()?;
        let populated_transaction = PopulatedTransaction::new(&cctx, registry_units);
        verify(&populated_transaction)?;
    }
    Ok(tx)
}

/// Sign a transaction using Dilithium3, returns a new transaction with the signatures added.
/// The resulting transaction may be partially signed if the supplied keys are not sufficient
/// to sign all of its inputs.
pub fn sign<'a>(tx: &'a Transaction, privkeys: &[[u8; 32]]) -> Result<&'a Transaction> {
    Ok(sign_with_multiple_v3(tx, privkeys)?.unwrap())
}

/// `createInputSignature()` is a helper function to sign a transaction input with a specific SigHash type using a private key.
/// @category Wallet SDK
#[wasm_bindgen(js_name = "createInputSignature")]
pub fn create_input_signature(
    tx: &Transaction,
    input_index: u8,
    private_key: &PrivateKey,
    sighash_type: Option<SighashType>,
) -> Result<HexString> {
    let (cctx, registry_units) = tx.tx_and_registry_units()?;
    let populated_transaction = PopulatedTransaction::new(&cctx, registry_units);

    let signature = sign_input(&populated_transaction, input_index.into(), private_key.seed_bytes(), sighash_type.unwrap_or(SighashType::All).into());
    Ok(signature.to_hex().into())
}

/// @category Wallet SDK
#[wasm_bindgen(js_name=signScriptHash)]
pub fn sign_script_hash(script_hash: JsValue, privkey: &PrivateKey) -> Result<String> {
    let script_hash = from_value(script_hash)?;
    let result = sign_hash(script_hash, privkey.seed_bytes())?;
    Ok(result.to_hex())
}

fn sign_hash(_sig_hash: Hash, _privkey: &[u8; 32]) -> Result<Vec<u8>> {
    Err(Error::Custom("Legacy Dilithium signing is removed; use SARAS-256-W16".to_string()))
}
