//!
//! Dedicated Signatureless STARK account.
//!
//! Address:
//!   Version 130
//!   32-byte Goldilocks Poseidon2 commitment
//!
//! Authorization:
//!   FLASH_STARK proof path
//!   No conventional account signature
//!

use crate::account::Inner;
use crate::imports::*;
use sahyadri_addresses::Version;

pub const SIGNATURELESS_STARK_ACCOUNT_KIND: &str = "sahyadri-signatureless-stark-standard";

pub struct Ctor {}

#[async_trait]
impl Factory for Ctor {
    fn name(&self) -> String {
        "Signatureless STARK".to_string()
    }

    fn description(&self) -> String {
        "Goldilocks Poseidon2 Signatureless STARK Account".to_string()
    }

    async fn try_load(
        &self,
        wallet: &Arc<Wallet>,
        storage: &AccountStorage,
        meta: Option<Arc<AccountMetadata>>,
    ) -> Result<Arc<dyn Account>> {
        Ok(Arc::new(SignaturelessStark::try_load(wallet, storage, meta).await?))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub struct Payload {
    pub address: [u8; 32],
}

impl Payload {
    pub fn new(address: [u8; 32]) -> Self {
        Self { address }
    }

    pub fn try_load(storage: &AccountStorage) -> Result<Self> {
        Ok(Self::try_from_slice(storage.serialized.as_slice())?)
    }
}

impl Storable for Payload {
    const STORAGE_MAGIC: u32 = 0x53514153;
    const STORAGE_VERSION: u32 = 0;
}

impl AccountStorable for Payload {}

impl BorshSerialize for Payload {
    fn serialize<W: std::io::Write>(&self, writer: &mut W) -> std::io::Result<()> {
        StorageHeader::new(Self::STORAGE_MAGIC, Self::STORAGE_VERSION).serialize(writer)?;

        BorshSerialize::serialize(&self.address, writer)?;

        Ok(())
    }
}

impl BorshDeserialize for Payload {
    fn deserialize_reader<R: std::io::Read>(reader: &mut R) -> IoResult<Self> {
        let StorageHeader { .. } =
            StorageHeader::deserialize_reader(reader)?.try_magic(Self::STORAGE_MAGIC)?.try_version(Self::STORAGE_VERSION)?;

        let address = <[u8; 32]>::deserialize_reader(reader)?;

        Ok(Self { address })
    }
}

pub struct SignaturelessStark {
    inner: Arc<Inner>,
    prv_key_data_id: PrvKeyDataId,
    address: [u8; 32],
}

impl SignaturelessStark {
    pub async fn try_new(
        wallet: &Arc<Wallet>,
        name: Option<String>,
        address: [u8; 32],
        prv_key_data_id: PrvKeyDataId,
    ) -> Result<Self> {
        let settings = AccountSettings { name, ..Default::default() };

        // The account ID is bound to both the private-key-data ID
        // and the complete 32-byte Signatureless STARK address.
        let hashes = from_signatureless_stark::<2>(&prv_key_data_id, &address);

        let (id, storage_key) = make_account_hashes(hashes);

        let inner = Arc::new(Inner::new(wallet, id, storage_key, settings));

        Ok(Self { inner, prv_key_data_id, address })
    }

    pub async fn try_load(wallet: &Arc<Wallet>, storage: &AccountStorage, _meta: Option<Arc<AccountMetadata>>) -> Result<Self> {
        let payload = Payload::try_load(storage)?;

        let inner = Arc::new(Inner::from_storage(wallet, storage));

        let prv_key_data_id: PrvKeyDataId = storage.prv_key_data_ids.clone().try_into()?;

        Ok(Self { inner, prv_key_data_id, address: payload.address })
    }

    pub fn address_bytes(&self) -> &[u8; 32] {
        &self.address
    }
}

#[async_trait]
impl Account for SignaturelessStark {
    fn inner(&self) -> &Arc<Inner> {
        &self.inner
    }

    fn account_kind(&self) -> AccountKind {
        SIGNATURELESS_STARK_ACCOUNT_KIND.into()
    }

    fn prv_key_data_id(&self) -> Result<&PrvKeyDataId> {
        Ok(&self.prv_key_data_id)
    }

    fn as_dyn_arc(self: Arc<Self>) -> Arc<dyn Account> {
        self
    }

    // This account does not use conventional signature operations.
    fn sig_op_count(&self) -> u8 {
        0
    }

    fn minimum_signatures(&self) -> u16 {
        0
    }

    fn receive_address(&self) -> Result<Address> {
        Ok(Address::new(self.inner().wallet.address_prefix()?, Version::SignaturelessStark, &self.address))
    }

    fn change_address(&self) -> Result<Address> {
        self.receive_address()
    }

    fn to_storage(&self) -> Result<AccountStorage> {
        let settings = self.context().settings.clone();
        let payload = Payload::new(self.address);

        AccountStorage::try_new(
            SIGNATURELESS_STARK_ACCOUNT_KIND.into(),
            self.id(),
            self.storage_key(),
            self.prv_key_data_id.into(),
            settings,
            payload,
        )
    }

    fn metadata(&self) -> Result<Option<AccountMetadata>> {
        Ok(None)
    }

    fn descriptor(&self) -> Result<AccountDescriptor> {
        let receive_address = self.receive_address().ok();

        Ok(AccountDescriptor::new(
            SIGNATURELESS_STARK_ACCOUNT_KIND.into(),
            *self.id(),
            self.name(),
            self.balance(),
            self.prv_key_data_id.into(),
            receive_address.clone(),
            receive_address.clone(),
            receive_address.map(|address| vec![address]),
        ))
    }

    fn create_address_private_keys<'l>(
        self: Arc<Self>,
        _key_data: &PrvKeyData,
        _payment_secret: &Option<Secret>,
        _addresses: &[&'l Address],
    ) -> Result<Vec<(&'l Address, sahyadri_bip32::DilithiumSeed)>> {
        Err(Error::Custom("Signatureless STARK account must use FLASH_STARK authorization, not legacy PSKT signing".to_string()))
    }
}
