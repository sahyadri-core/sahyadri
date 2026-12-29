use super::error::ConversionError;
use crate::pb as sahyadri_rpc;
use sahyadri_hashes::Hash;

// ----------------------------------------------------------------------------
// consensus_core to sahyadri_rpc
// ----------------------------------------------------------------------------

impl From<Hash> for sahyadri_rpc::Hash {
    fn from(hash: Hash) -> Self {
        Self { bytes: Vec::from(hash.as_bytes()) }
    }
}

impl From<&Hash> for sahyadri_rpc::Hash {
    fn from(hash: &Hash) -> Self {
        Self { bytes: Vec::from(hash.as_bytes()) }
    }
}

// ----------------------------------------------------------------------------
// sahyadri_rpc to consensus_core
// ----------------------------------------------------------------------------

impl TryFrom<sahyadri_rpc::Hash> for Hash {
    type Error = ConversionError;

    fn try_from(hash: sahyadri_rpc::Hash) -> Result<Self, Self::Error> {
        Ok(Self::from_bytes(hash.bytes.as_slice().try_into()?))
    }
}
