//!
//! Private key storage and encryption.
//!

use crate::derivation::create_xpub_from_xprv;
use crate::imports::*;
use sahyadri_bip32::{ExtendedPrivateKey, ExtendedPublicKey, Language, Mnemonic};
use sahyadri_utils::hex::ToHex;
use sahyadri_wallet_keys::prelude::PrivateKey as SecretKey;
use xxhash_rust::xxh3::xxh3_64;

#[derive(Clone, Debug, Serialize, Deserialize, BorshSerialize, BorshDeserialize)]
pub enum PrvKeyDataVariantKind {
    Mnemonic,
    Bip39Seed,
    ExtendedPrivateKey,
    SecretKey,
    SignaturelessStarkSecretKey,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[serde(tag = "key-variant", content = "key-data")]
pub enum PrvKeyDataVariant {
    // 12 or 24 word bip39 mnemonic
    Mnemonic(String),
    // Bip39 seed (generated from mnemonic)
    Bip39Seed(String),
    // Extended Private Key (XPrv)
    ExtendedPrivateKey(String),
    // Dilithium3::SecretKey
    SecretKey(String),
    SignaturelessStarkSecretKey(String),
}

impl BorshSerialize for PrvKeyDataVariant {
    fn serialize<W: std::io::Write>(&self, writer: &mut W) -> std::io::Result<()> {
        StorageHeader::new(Self::MAGIC, Self::VERSION).serialize(writer)?;
        let kind = self.kind();
        let string = self.get_string();
        BorshSerialize::serialize(&kind, writer)?;
        BorshSerialize::serialize(string.as_str(), writer)?;

        Ok(())
    }
}

impl BorshDeserialize for PrvKeyDataVariant {
    fn deserialize_reader<R: std::io::Read>(reader: &mut R) -> IoResult<Self> {
        let StorageHeader { .. } = StorageHeader::deserialize_reader(reader)?.try_magic(Self::MAGIC)?.try_version(Self::VERSION)?;

        let kind: PrvKeyDataVariantKind = BorshDeserialize::deserialize_reader(reader)?;
        let string: String = BorshDeserialize::deserialize_reader(reader)?;

        match kind {
            PrvKeyDataVariantKind::Mnemonic => Ok(Self::Mnemonic(string)),
            PrvKeyDataVariantKind::Bip39Seed => Ok(Self::Bip39Seed(string)),
            PrvKeyDataVariantKind::ExtendedPrivateKey => Ok(Self::ExtendedPrivateKey(string)),
            PrvKeyDataVariantKind::SecretKey => Ok(Self::SecretKey(string)),
            PrvKeyDataVariantKind::SignaturelessStarkSecretKey => Ok(Self::SignaturelessStarkSecretKey(string)),
        }
    }
}

impl PrvKeyDataVariant {
    const MAGIC: u32 = 0x5652504b;
    const VERSION: u32 = 0;

    pub fn kind(&self) -> PrvKeyDataVariantKind {
        match self {
            PrvKeyDataVariant::Mnemonic(_) => PrvKeyDataVariantKind::Mnemonic,
            PrvKeyDataVariant::Bip39Seed(_) => PrvKeyDataVariantKind::Bip39Seed,
            PrvKeyDataVariant::ExtendedPrivateKey(_) => PrvKeyDataVariantKind::ExtendedPrivateKey,
            PrvKeyDataVariant::SecretKey(_) => PrvKeyDataVariantKind::SecretKey,
            PrvKeyDataVariant::SignaturelessStarkSecretKey(_) => PrvKeyDataVariantKind::SignaturelessStarkSecretKey,
        }
    }

    pub fn from_mnemonic(mnemonic: Mnemonic) -> Self {
        PrvKeyDataVariant::Mnemonic(mnemonic.phrase_string())
    }

    pub fn from_secret_key(secret_key: SecretKey) -> Self {
        PrvKeyDataVariant::SecretKey(secret_key.seed_bytes().to_vec().to_hex())
    }

    pub fn from_signatureless_stark_secret_key(secret_key: &[u8]) -> Result<Self> {
        if secret_key.len() != 64 {
            return Err(Error::Custom(format!("Signatureless STARK secret key must be exactly 64 bytes, got {}", secret_key.len())));
        }

        let mut bytes = secret_key.to_vec();
        let encoded = bytes.to_hex();
        bytes.zeroize();

        Ok(PrvKeyDataVariant::SignaturelessStarkSecretKey(encoded))
    }

    pub fn get_string(&self) -> Zeroizing<String> {
        match self {
            PrvKeyDataVariant::Mnemonic(s) => Zeroizing::new(s.clone()),
            PrvKeyDataVariant::Bip39Seed(s) => Zeroizing::new(s.clone()),
            PrvKeyDataVariant::ExtendedPrivateKey(s) => Zeroizing::new(s.clone()),
            PrvKeyDataVariant::SecretKey(s) => Zeroizing::new(s.clone()),
            PrvKeyDataVariant::SignaturelessStarkSecretKey(s) => Zeroizing::new(s.clone()),
        }
    }

    pub fn id(&self) -> PrvKeyDataId {
        let s = PrvKeyDataVariant::get_string(self); //self.get_string();
        PrvKeyDataId::new(xxh3_64(s.as_bytes()))
    }
}

impl Zeroize for PrvKeyDataVariant {
    fn zeroize(&mut self) {
        match self {
            PrvKeyDataVariant::Mnemonic(s) => s.zeroize(),
            PrvKeyDataVariant::Bip39Seed(s) => s.zeroize(),
            PrvKeyDataVariant::ExtendedPrivateKey(s) => s.zeroize(),
            PrvKeyDataVariant::SecretKey(s) => s.zeroize(),
            PrvKeyDataVariant::SignaturelessStarkSecretKey(s) => s.zeroize(),
        }
    }
}
impl Drop for PrvKeyDataVariant {
    fn drop(&mut self) {
        self.zeroize()
    }
}

impl ZeroizeOnDrop for PrvKeyDataVariant {}

#[derive(Clone, Debug, Serialize, Deserialize, BorshSerialize, BorshDeserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrvKeyDataPayload {
    prv_key_variant: PrvKeyDataVariant,
}

impl PrvKeyDataPayload {
    pub fn try_new_with_mnemonic(mnemonic: Mnemonic) -> Result<Self> {
        Ok(Self { prv_key_variant: PrvKeyDataVariant::from_mnemonic(mnemonic) })
    }

    pub fn try_new_with_secret_key(secret_key: SecretKey) -> Result<Self> {
        Ok(Self { prv_key_variant: PrvKeyDataVariant::from_secret_key(secret_key) })
    }

    pub fn try_new_with_signatureless_stark_secret_key(secret_key: &[u8]) -> Result<Self> {
        Ok(Self { prv_key_variant: PrvKeyDataVariant::from_signatureless_stark_secret_key(secret_key)? })
    }

    pub fn get_xprv(&self, payment_secret: Option<&Secret>) -> Result<ExtendedPrivateKey<sahyadri_bip32::DilithiumSeed>> {
        let payment_secret = payment_secret.map(|s| std::str::from_utf8(s.as_ref())).transpose()?;

        match &self.prv_key_variant {
            PrvKeyDataVariant::Mnemonic(mnemonic) => {
                let mnemonic = Mnemonic::new(mnemonic, Language::English)?;
                let xkey =
                    ExtendedPrivateKey::<sahyadri_bip32::DilithiumSeed>::new(mnemonic.to_seed(payment_secret.unwrap_or_default()))?;
                Ok(xkey)
            }
            PrvKeyDataVariant::Bip39Seed(seed) => {
                let seed = Zeroizing::new(Vec::from_hex(seed.as_ref())?);
                let xkey = ExtendedPrivateKey::<sahyadri_bip32::DilithiumSeed>::new(seed)?;
                Ok(xkey)
            }
            PrvKeyDataVariant::ExtendedPrivateKey(extended_private_key) => {
                let xkey: ExtendedPrivateKey<sahyadri_bip32::DilithiumSeed> = extended_private_key.parse()?;
                Ok(xkey)
            }
            PrvKeyDataVariant::SecretKey(_) | PrvKeyDataVariant::SignaturelessStarkSecretKey(_) => Err(Error::XPrvSupport),
        }
    }

    pub fn as_mnemonic(&self) -> Result<Option<Mnemonic>> {
        match &self.prv_key_variant {
            PrvKeyDataVariant::Mnemonic(mnemonic) => Ok(Some(Mnemonic::new(mnemonic.clone(), Language::English)?)),
            _ => Ok(None),
        }
    }

    pub fn as_variant(&self) -> Zeroizing<PrvKeyDataVariant> {
        Zeroizing::new(self.prv_key_variant.clone())
    }

    pub fn as_secret_key(&self) -> Result<Option<sahyadri_bip32::DilithiumSeed>> {
        match &self.prv_key_variant {
            PrvKeyDataVariant::SecretKey(private_key) => {
                let bytes: Vec<u8> = sahyadri_utils::hex::FromHex::from_hex(private_key.as_str())
                    .map_err(|e| crate::error::Error::Custom(format!("hex decode: {}", e)))?;
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                Ok(Some(sahyadri_bip32::DilithiumSeed(arr)))
            }
            _ => Ok(None),
        }
    }

    pub fn as_signatureless_stark_secret_key(&self) -> Result<Option<Zeroizing<[u8; 64]>>> {
        match &self.prv_key_variant {
            PrvKeyDataVariant::SignaturelessStarkSecretKey(private_key) => {
                let decoded: Vec<u8> = sahyadri_utils::hex::FromHex::from_hex(private_key.as_str())
                    .map_err(|e| Error::Custom(format!("hex decode: {}", e)))?;
                let decoded = Zeroizing::new(decoded);

                if decoded.len() != 64 {
                    return Err(Error::Custom(format!(
                        "Signatureless STARK secret key must be exactly 64 bytes, got {}",
                        decoded.len()
                    )));
                }

                let mut key = [0u8; 64];
                key.copy_from_slice(decoded.as_slice());
                Ok(Some(Zeroizing::new(key)))
            }
            _ => Ok(None),
        }
    }

    /// Return the SALHER secret represented by this key-data payload.
    ///
    /// Existing raw 64-byte SALHER keys are returned unchanged.
    /// A BIP39 mnemonic derives its account-zero SALHER key using the
    /// optional BIP39 payment passphrase.
    pub fn derive_salher_master_secret(&self, bip39_passphrase: Option<&str>) -> Result<Option<Zeroizing<[u8; 32]>>> {
        match &self.prv_key_variant {
            PrvKeyDataVariant::SignaturelessStarkSecretKey(_) => {
                let Some(decoded) = self.as_signatureless_stark_secret_key()? else {
                    return Ok(None);
                };
                use sha3::{Digest, Sha3_256};
                let mut h = Sha3_256::new();
                h.update(b"SAHYADRI_SALHER_KEY_DERIVE");
                h.update(decoded.as_slice());
                let out: [u8; 32] = h.finalize().into();
                Ok(Some(Zeroizing::new(out)))
            }
            PrvKeyDataVariant::Mnemonic(mnemonic) => {
                let secret_key = crate::shamir_backup::derive_salher_secret_from_mnemonic(mnemonic, bip39_passphrase)
                    .map_err(|error| Error::custom(format!("SALHER mnemonic derivation failed: {error}")))?;
                Ok(Some(secret_key))
            }
            _ => Ok(None),
        }
    }

    pub fn derive_signatureless_stark_secret_key(&self, bip39_passphrase: Option<&str>) -> Result<Option<Zeroizing<[u8; 64]>>> {
        match &self.prv_key_variant {
            PrvKeyDataVariant::SignaturelessStarkSecretKey(_) => self.as_signatureless_stark_secret_key(),
            PrvKeyDataVariant::Mnemonic(mnemonic) => {
                let secret_key = crate::shamir_backup::derive_salher_account_key_from_mnemonic(mnemonic, bip39_passphrase)
                    .map_err(|error| Error::custom(format!("SALHER mnemonic derivation failed: {error}")))?;

                Ok(Some(secret_key))
            }
            _ => Ok(None),
        }
    }

    pub fn id(&self) -> PrvKeyDataId {
        self.prv_key_variant.id()
    }
}

impl Zeroize for PrvKeyDataPayload {
    fn zeroize(&mut self) {
        self.prv_key_variant.zeroize();
    }
}

impl Drop for PrvKeyDataPayload {
    fn drop(&mut self) {
        self.zeroize()
    }
}

impl ZeroizeOnDrop for PrvKeyDataPayload {}

#[derive(Clone, Debug, Serialize, Deserialize, BorshSerialize, BorshDeserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrvKeyData {
    pub id: PrvKeyDataId,
    pub name: Option<String>,
    pub payload: Encryptable<PrvKeyDataPayload>,
}

impl PrvKeyData {
    pub async fn create_xpub(
        &self,
        payment_secret: Option<&Secret>,
        account_kind: AccountKind,
        account_index: u64,
    ) -> Result<ExtendedPublicKey<sahyadri_bip32::DilithiumPkHash>> {
        let payload = self.payload.decrypt(payment_secret)?;
        let xprv = payload.get_xprv(payment_secret)?;
        create_xpub_from_xprv(xprv, account_kind, account_index).await
    }

    pub fn get_xprv(&self, payment_secret: Option<&Secret>) -> Result<ExtendedPrivateKey<sahyadri_bip32::DilithiumSeed>> {
        let payload = self.payload.decrypt(payment_secret)?;
        payload.get_xprv(payment_secret)
    }

    pub fn as_mnemonic(&self, payment_secret: Option<&Secret>) -> Result<Option<Mnemonic>> {
        let payload = self.payload.decrypt(payment_secret)?;
        payload.as_mnemonic()
    }

    pub fn as_variant(&self, payment_secret: Option<&Secret>) -> Result<Zeroizing<PrvKeyDataVariant>> {
        let payload = self.payload.decrypt(payment_secret)?;
        Ok(payload.as_variant())
    }

    pub fn try_from_mnemonic(
        mnemonic: Mnemonic,
        payment_secret: Option<&Secret>,
        encryption_kind: EncryptionKind,
        name: Option<String>,
    ) -> Result<Self> {
        let key_data_payload = PrvKeyDataPayload::try_new_with_mnemonic(mnemonic)?;
        let key_data_payload_id = key_data_payload.id();
        let key_data_payload = Encryptable::Plain(key_data_payload);

        let mut prv_key_data = PrvKeyData::new(key_data_payload_id, name, key_data_payload);
        if let Some(payment_secret) = payment_secret {
            prv_key_data.encrypt(payment_secret, encryption_kind)?;
        } else {
            log::warn!("Wallet keys stored WITHOUT encryption — file compromise equals total key loss");
        }

        Ok(prv_key_data)
    }

    pub fn as_secret_key(&self, payment_secret: Option<&Secret>) -> Result<Option<sahyadri_bip32::DilithiumSeed>> {
        let payload = self.payload.decrypt(payment_secret)?;
        payload.as_secret_key()
    }

    pub fn as_salher_master_secret(&self, payment_secret: Option<&Secret>) -> Result<Option<Zeroizing<[u8; 32]>>> {
        let payload = self.payload.decrypt(payment_secret)?;
        let bip39_passphrase = payment_secret.map(|secret| std::str::from_utf8(secret.as_ref())).transpose()?;
        payload.derive_salher_master_secret(bip39_passphrase)
    }

    pub fn as_signatureless_stark_secret_key(&self, payment_secret: Option<&Secret>) -> Result<Option<Zeroizing<[u8; 64]>>> {
        let payload = self.payload.decrypt(payment_secret)?;

        // payment_secret is the optional BIP39 passphrase in the
        // existing wallet model. wallet_secret remains separate.
        let bip39_passphrase = payment_secret.map(|secret| std::str::from_utf8(secret.as_ref())).transpose()?;

        payload.derive_signatureless_stark_secret_key(bip39_passphrase)
    }

    pub fn try_from_secret_key(
        secret_key: sahyadri_wallet_keys::prelude::PrivateKey,
        payment_secret: Option<&Secret>,
        encryption_kind: EncryptionKind,
        name: Option<String>,
    ) -> Result<Self> {
        let key_data_payload = PrvKeyDataPayload::try_new_with_secret_key(secret_key)?;
        let key_data_payload_id = key_data_payload.id();
        let key_data_payload = Encryptable::Plain(key_data_payload);

        let mut prv_key_data = PrvKeyData::new(key_data_payload_id, name, key_data_payload);
        if let Some(payment_secret) = payment_secret {
            prv_key_data.encrypt(payment_secret, encryption_kind)?;
        } else {
            log::warn!("Wallet keys stored WITHOUT encryption — file compromise equals total key loss");
        }

        Ok(prv_key_data)
    }
    pub fn try_from_signatureless_stark_secret_key(
        secret_key: &[u8],
        payment_secret: Option<&Secret>,
        encryption_kind: EncryptionKind,
        name: Option<String>,
    ) -> Result<Self> {
        let key_data_payload = PrvKeyDataPayload::try_new_with_signatureless_stark_secret_key(secret_key)?;
        let key_data_payload_id = key_data_payload.id();
        let key_data_payload = Encryptable::Plain(key_data_payload);

        let mut prv_key_data = PrvKeyData::new(key_data_payload_id, name, key_data_payload);
        if let Some(payment_secret) = payment_secret {
            prv_key_data.encrypt(payment_secret, encryption_kind)?;
        } else {
            log::warn!("Wallet keys stored WITHOUT encryption — file compromise equals total key loss");
        }

        Ok(prv_key_data)
    }
}

impl AsRef<PrvKeyData> for PrvKeyData {
    fn as_ref(&self) -> &PrvKeyData {
        self
    }
}

impl Zeroize for PrvKeyData {
    fn zeroize(&mut self) {
        self.id.zeroize();
        self.name.zeroize();
        self.payload.zeroize();
    }
}

impl Drop for PrvKeyData {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl PrvKeyData {
    pub fn new(id: PrvKeyDataId, name: Option<String>, payload: Encryptable<PrvKeyDataPayload>) -> Self {
        Self { id, payload, name }
    }

    pub fn try_new_from_mnemonic(
        mnemonic: Mnemonic,
        payment_secret: Option<&Secret>,
        encryption_kind: EncryptionKind,
    ) -> Result<Self> {
        let payload = PrvKeyDataPayload::try_new_with_mnemonic(mnemonic)?;
        let mut prv_key_data = Self { id: payload.id(), payload: Encryptable::Plain(payload), name: None };
        if let Some(payment_secret) = payment_secret {
            prv_key_data.encrypt(payment_secret, encryption_kind)?;
        }

        Ok(prv_key_data)
    }

    pub fn try_new_from_secret_key(
        secret_key: sahyadri_wallet_keys::prelude::PrivateKey,
        payment_secret: Option<&Secret>,
        encryption_kind: EncryptionKind,
    ) -> Result<Self> {
        let payload = PrvKeyDataPayload::try_new_with_secret_key(secret_key)?;
        let mut prv_key_data = Self { id: payload.id(), payload: Encryptable::Plain(payload), name: None };
        if let Some(payment_secret) = payment_secret {
            prv_key_data.encrypt(payment_secret, encryption_kind)?;
        }

        Ok(prv_key_data)
    }

    pub fn encrypt(&mut self, secret: &Secret, encryption_kind: EncryptionKind) -> Result<()> {
        self.payload = self.payload.into_encrypted(secret, encryption_kind)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::*;

    #[test]
    fn test_storage_prv_key_data() -> Result<()> {
        let storable_in = PrvKeyDataVariant::Bip39Seed("lorem ipsum".to_string());
        let guard = StorageGuard::new(&storable_in);
        let storable_out = guard.validate()?;

        match &storable_out {
            PrvKeyDataVariant::Bip39Seed(s) => assert_eq!(s, "lorem ipsum"),
            _ => unreachable!("invalid prv key variant storage data"),
        }

        Ok(())
    }

    #[test]
    fn signatureless_stark_mnemonic_derives_with_bip39_passphrase() -> Result<()> {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mnemonic = Mnemonic::new(phrase, Language::English)?;

        let payload = PrvKeyDataPayload::try_new_with_mnemonic(mnemonic)?;

        let derived = payload.derive_signatureless_stark_secret_key(Some("TREZOR"))?.expect("mnemonic should derive an SALHER key");

        let direct =
            crate::shamir_backup::derive_salher_account_key_from_mnemonic(phrase, Some("TREZOR")).expect("direct derivation should succeed");

        assert_eq!(&derived[..], &direct[..]);

        let without_passphrase =
            payload.derive_signatureless_stark_secret_key(None)?.expect("mnemonic should derive without passphrase");

        assert_ne!(&derived[..], &without_passphrase[..]);

        Ok(())
    }

    #[test]
    fn signatureless_stark_secret_key_storage_roundtrip() -> Result<()> {
        let key = [0x5au8; 64];
        let storable_in = PrvKeyDataVariant::from_signatureless_stark_secret_key(&key)?;
        let guard = StorageGuard::new(&storable_in);
        let storable_out = guard.validate()?;

        match &storable_out {
            PrvKeyDataVariant::SignaturelessStarkSecretKey(encoded) => {
                assert_eq!(encoded, &key.to_vec().to_hex());
            }
            _ => panic!("wrong private-key variant after storage roundtrip"),
        }

        let payload = PrvKeyDataPayload::try_new_with_signatureless_stark_secret_key(&key)?;
        let decoded = payload.as_signatureless_stark_secret_key()?.expect("signatureless secret key should be present");

        assert_eq!(&decoded[..], &key[..]);
        assert!(payload.as_secret_key()?.is_none());

        let key_data = PrvKeyData::try_from_signatureless_stark_secret_key(&key, None, EncryptionKind::XChaCha20Poly1305, None)?;
        let decoded = key_data.as_signatureless_stark_secret_key(None)?.expect("signatureless secret key should be present");
        assert_eq!(&decoded[..], &key[..]);

        Ok(())
    }

    #[test]
    fn signatureless_stark_secret_key_rejects_invalid_lengths() {
        let short = [0u8; 63];
        let long = [0u8; 65];

        assert!(PrvKeyDataVariant::from_signatureless_stark_secret_key(&short).is_err());
        assert!(PrvKeyDataPayload::try_new_with_signatureless_stark_secret_key(&long).is_err());
    }
}
