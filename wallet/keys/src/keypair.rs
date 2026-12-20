//!
//! [`keypair`](mod@self) module encapsulates [`Keypair`] and [`PrivateKey`].
//!

use crate::imports::*;
use sha2::{Digest, Sha256};

/// Seed-backed key container (legacy Dilithium removed; use SARAS-256-W16 for signing).
/// @category Wallet SDK
#[derive(Clone, CastFromJs)]
#[wasm_bindgen(inspectable)]
pub struct Keypair {
    seed: [u8; 32],
}

#[wasm_bindgen]
impl Keypair {
    fn new(seed: [u8; 32]) -> Self {
        Self { seed }
    }

    /// Get the derived 32-byte commitment of this [`Keypair`].
    #[wasm_bindgen(getter = publicKey)]
    pub fn get_public_key(&self) -> String {
        Sha256::digest(self.seed).to_vec().to_hex()
    }

    /// Get the [`PrivateKey`] seed of this [`Keypair`].
    #[wasm_bindgen(getter = privateKey)]
    pub fn get_private_key(&self) -> String {
        self.seed.to_vec().to_hex()
    }

    /// Get the [`Address`] of this [`Keypair`].
    #[wasm_bindgen(js_name = toAddress)]
    pub fn to_address(&self, network: &NetworkTypeT) -> Result<Address> {
        let payload = Sha256::digest(self.seed);
        let address = Address::new(network.try_into()?, AddressVersion::SignaturelessStark, &payload[..32]);
        Ok(address)
    }

    /// Legacy Dilithium keypair generation has been removed.
    #[wasm_bindgen]
    pub fn random() -> Result<Keypair, JsError> {
        Err(JsError::new("Legacy Dilithium keypair generation is removed; use SARAS-256-W16"))
    }

    /// Create a new [`Keypair`] from a [`PrivateKey`] seed.
    #[wasm_bindgen(js_name = "fromPrivateKey")]
    pub fn from_private_key(secret_key: &PrivateKey) -> Result<Keypair, JsError> {
        Ok(Keypair::new(*secret_key.seed_bytes()))
    }
}

impl TryCastFromJs for Keypair {
    type Error = Error;
    fn try_cast_from<'a, R>(value: &'a R) -> Result<Cast<'a, Self>, Self::Error>
    where
        R: AsRef<JsValue> + 'a,
    {
        Ok(Self::try_ref_from_js_value_as_cast(value)?)
    }
}
