use crate::PublicKey;
use crate::Result;
use crate::types::*;
use sha2::{Digest, Sha256};

/// Trait for private key types which can be derived using BIP32.
pub trait PrivateKey: Sized {
    type PublicKey: PublicKey;
    fn from_bytes(bytes: &PrivateKeyBytes) -> Result<Self>;
    fn to_bytes(&self) -> PrivateKeyBytes;
    fn derive_child(&self, other: PrivateKeyBytes) -> Result<Self>;
    fn public_key(&self) -> Self::PublicKey;
}

/// Seed-based private key for BIP32 derivation.
#[derive(Clone)]
pub struct Bip32Seed(pub [u8; 32]);

impl PrivateKey for Bip32Seed {
    type PublicKey = crate::Bip32PkHash;

    fn from_bytes(bytes: &PrivateKeyBytes) -> Result<Self> {
        Ok(Bip32Seed(*bytes))
    }

    fn to_bytes(&self) -> PrivateKeyBytes {
        self.0
    }

    fn derive_child(&self, other: PrivateKeyBytes) -> Result<Self> {
        let mut hasher = Sha256::new();
        hasher.update(self.0);
        hasher.update(other);
        let hash = hasher.finalize();
        let mut child_seed = [0u8; 32];
        child_seed.copy_from_slice(&hash[..32]);
        Ok(Bip32Seed(child_seed))
    }

    fn public_key(&self) -> Self::PublicKey {
        let hash = Sha256::digest(self.0);
        let mut pk_bytes = [0u8; 32];
        pk_bytes.copy_from_slice(&hash[..32]);
        crate::Bip32PkHash(pk_bytes)
    }
}
