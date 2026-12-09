//!
//! Wallet transaction data variants.
//!

use super::RegistryUnitRecord;
use crate::imports::*;
use sahyadri_consensus_core::tx::Transaction;
pub use sahyadri_consensus_core::tx::TransactionId;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
// the reason the struct is renamed kebab-case and then
// each field is renamed to camelCase is to force the
// enum tags to be lower-kebab-case.
#[serde(rename_all = "kebab-case")]
pub enum TransactionData {
    Reorg {
        #[serde(rename = "registry_unitEntries")]
        registry_unit_entries: Vec<RegistryUnitRecord>,
        #[serde(rename = "value")]
        aggregate_input_value: u64,
    },
    Incoming {
        #[serde(rename = "registry_unitEntries")]
        registry_unit_entries: Vec<RegistryUnitRecord>,
        #[serde(rename = "value")]
        aggregate_input_value: u64,
    },
    Stasis {
        #[serde(rename = "registry_unitEntries")]
        registry_unit_entries: Vec<RegistryUnitRecord>,
        #[serde(rename = "value")]
        aggregate_input_value: u64,
    },
    External {
        #[serde(rename = "registry_unitEntries")]
        registry_unit_entries: Vec<RegistryUnitRecord>,
        #[serde(rename = "value")]
        aggregate_input_value: u64,
    },
    Batch {
        fees: u64,
        #[serde(rename = "inputValue")]
        aggregate_input_value: u64,
        #[serde(rename = "outputValue")]
        aggregate_output_value: u64,
        transaction: Transaction,
        #[serde(rename = "paymentValue")]
        payment_value: Option<u64>,
        #[serde(rename = "changeValue")]
        change_value: u64,
        #[serde(rename = "acceptedDaaScore")]
        accepted_daa_score: Option<u64>,
        #[serde(rename = "registry_unitEntries")]
        #[serde(default)]
        registry_unit_entries: Vec<RegistryUnitRecord>,
    },
    Outgoing {
        fees: u64,
        #[serde(rename = "inputValue")]
        aggregate_input_value: u64,
        #[serde(rename = "outputValue")]
        aggregate_output_value: u64,
        transaction: Transaction,
        #[serde(rename = "paymentValue")]
        payment_value: Option<u64>,
        #[serde(rename = "changeValue")]
        change_value: u64,
        #[serde(rename = "acceptedDaaScore")]
        accepted_daa_score: Option<u64>,
        #[serde(rename = "registry_unitEntries")]
        #[serde(default)]
        registry_unit_entries: Vec<RegistryUnitRecord>,
    },
    TransferIncoming {
        fees: u64,
        #[serde(rename = "inputValue")]
        aggregate_input_value: u64,
        #[serde(rename = "outputValue")]
        aggregate_output_value: u64,
        transaction: Transaction,
        #[serde(rename = "paymentValue")]
        payment_value: Option<u64>,
        #[serde(rename = "changeValue")]
        change_value: u64,
        #[serde(rename = "acceptedDaaScore")]
        accepted_daa_score: Option<u64>,
        #[serde(rename = "registry_unitEntries")]
        registry_unit_entries: Vec<RegistryUnitRecord>,
    },
    TransferOutgoing {
        fees: u64,
        #[serde(rename = "inputValue")]
        aggregate_input_value: u64,
        #[serde(rename = "outputValue")]
        aggregate_output_value: u64,
        transaction: Transaction,
        #[serde(rename = "paymentValue")]
        payment_value: Option<u64>,
        #[serde(rename = "changeValue")]
        change_value: u64,
        #[serde(rename = "acceptedDaaScore")]
        accepted_daa_score: Option<u64>,
        #[serde(rename = "registry_unitEntries")]
        registry_unit_entries: Vec<RegistryUnitRecord>,
    },
    Change {
        #[serde(rename = "inputValue")]
        aggregate_input_value: u64,
        #[serde(rename = "outputValue")]
        aggregate_output_value: u64,
        transaction: Transaction,
        #[serde(rename = "paymentValue")]
        payment_value: Option<u64>,
        #[serde(rename = "changeValue")]
        change_value: u64,
        #[serde(rename = "acceptedDaaScore")]
        accepted_daa_score: Option<u64>,
        #[serde(rename = "registry_unitEntries")]
        registry_unit_entries: Vec<RegistryUnitRecord>,
    },
}

impl TransactionData {
    const STORAGE_MAGIC: u32 = 0x54445854;
    const STORAGE_VERSION: u32 = 0;

    pub fn kind(&self) -> TransactionKind {
        match self {
            TransactionData::Reorg { .. } => TransactionKind::Reorg,
            TransactionData::Stasis { .. } => TransactionKind::Stasis,
            TransactionData::Incoming { .. } => TransactionKind::Incoming,
            TransactionData::External { .. } => TransactionKind::External,
            TransactionData::Outgoing { .. } => TransactionKind::Outgoing,
            TransactionData::Batch { .. } => TransactionKind::Batch,
            TransactionData::TransferIncoming { .. } => TransactionKind::TransferIncoming,
            TransactionData::TransferOutgoing { .. } => TransactionKind::TransferOutgoing,
            TransactionData::Change { .. } => TransactionKind::Change,
        }
    }

    pub fn has_address(&self, address: &Address) -> bool {
        match self {
            TransactionData::Reorg { registry_unit_entries, .. } => {
                registry_unit_entries.iter().any(|registry_unit| registry_unit.address.as_ref() == Some(address))
            }
            TransactionData::Stasis { registry_unit_entries, .. } => {
                registry_unit_entries.iter().any(|registry_unit| registry_unit.address.as_ref() == Some(address))
            }
            TransactionData::Incoming { registry_unit_entries, .. } => {
                registry_unit_entries.iter().any(|registry_unit| registry_unit.address.as_ref() == Some(address))
            }
            TransactionData::External { registry_unit_entries, .. } => {
                registry_unit_entries.iter().any(|registry_unit| registry_unit.address.as_ref() == Some(address))
            }
            TransactionData::Outgoing { registry_unit_entries, .. } => {
                registry_unit_entries.iter().any(|registry_unit| registry_unit.address.as_ref() == Some(address))
            }
            TransactionData::Batch { registry_unit_entries, .. } => {
                registry_unit_entries.iter().any(|registry_unit| registry_unit.address.as_ref() == Some(address))
            }
            TransactionData::TransferIncoming { registry_unit_entries, .. } => {
                registry_unit_entries.iter().any(|registry_unit| registry_unit.address.as_ref() == Some(address))
            }
            TransactionData::TransferOutgoing { registry_unit_entries, .. } => {
                registry_unit_entries.iter().any(|registry_unit| registry_unit.address.as_ref() == Some(address))
            }
            TransactionData::Change { registry_unit_entries, .. } => {
                registry_unit_entries.iter().any(|registry_unit| registry_unit.address.as_ref() == Some(address))
            }
        }
    }
}

impl BorshSerialize for TransactionData {
    fn serialize<W: std::io::Write>(&self, writer: &mut W) -> std::io::Result<()> {
        StorageHeader::new(Self::STORAGE_MAGIC, Self::STORAGE_VERSION).serialize(writer)?;

        let kind = self.kind();
        BorshSerialize::serialize(&kind, writer)?;

        match self {
            TransactionData::Reorg { registry_unit_entries, aggregate_input_value } => {
                BorshSerialize::serialize(registry_unit_entries, writer)?;
                BorshSerialize::serialize(aggregate_input_value, writer)?;
            }
            TransactionData::Incoming { registry_unit_entries, aggregate_input_value } => {
                BorshSerialize::serialize(registry_unit_entries, writer)?;
                BorshSerialize::serialize(aggregate_input_value, writer)?;
            }
            TransactionData::Stasis { registry_unit_entries, aggregate_input_value } => {
                BorshSerialize::serialize(registry_unit_entries, writer)?;
                BorshSerialize::serialize(aggregate_input_value, writer)?;
            }
            TransactionData::External { registry_unit_entries, aggregate_input_value } => {
                BorshSerialize::serialize(registry_unit_entries, writer)?;
                BorshSerialize::serialize(aggregate_input_value, writer)?;
            }
            TransactionData::Batch {
                fees,
                aggregate_input_value,
                aggregate_output_value,
                transaction,
                payment_value,
                change_value,
                accepted_daa_score,
                registry_unit_entries,
            } => {
                BorshSerialize::serialize(fees, writer)?;
                BorshSerialize::serialize(aggregate_input_value, writer)?;
                BorshSerialize::serialize(aggregate_output_value, writer)?;
                BorshSerialize::serialize(transaction, writer)?;
                BorshSerialize::serialize(payment_value, writer)?;
                BorshSerialize::serialize(change_value, writer)?;
                BorshSerialize::serialize(accepted_daa_score, writer)?;
                BorshSerialize::serialize(registry_unit_entries, writer)?;
            }
            TransactionData::Outgoing {
                fees,
                aggregate_input_value,
                aggregate_output_value,
                transaction,
                payment_value,
                change_value,
                accepted_daa_score,
                registry_unit_entries,
            } => {
                BorshSerialize::serialize(fees, writer)?;
                BorshSerialize::serialize(aggregate_input_value, writer)?;
                BorshSerialize::serialize(aggregate_output_value, writer)?;
                BorshSerialize::serialize(transaction, writer)?;
                BorshSerialize::serialize(payment_value, writer)?;
                BorshSerialize::serialize(change_value, writer)?;
                BorshSerialize::serialize(accepted_daa_score, writer)?;
                BorshSerialize::serialize(registry_unit_entries, writer)?;
            }
            TransactionData::TransferIncoming {
                fees,
                aggregate_input_value,
                aggregate_output_value,
                transaction,
                payment_value,
                change_value,
                accepted_daa_score,
                registry_unit_entries,
            } => {
                BorshSerialize::serialize(fees, writer)?;
                BorshSerialize::serialize(aggregate_input_value, writer)?;
                BorshSerialize::serialize(aggregate_output_value, writer)?;
                BorshSerialize::serialize(transaction, writer)?;
                BorshSerialize::serialize(payment_value, writer)?;
                BorshSerialize::serialize(change_value, writer)?;
                BorshSerialize::serialize(accepted_daa_score, writer)?;
                BorshSerialize::serialize(registry_unit_entries, writer)?;
            }
            TransactionData::TransferOutgoing {
                fees,
                aggregate_input_value,
                aggregate_output_value,
                transaction,
                payment_value,
                change_value,
                accepted_daa_score,
                registry_unit_entries,
            } => {
                BorshSerialize::serialize(fees, writer)?;
                BorshSerialize::serialize(aggregate_input_value, writer)?;
                BorshSerialize::serialize(aggregate_output_value, writer)?;
                BorshSerialize::serialize(transaction, writer)?;
                BorshSerialize::serialize(payment_value, writer)?;
                BorshSerialize::serialize(change_value, writer)?;
                BorshSerialize::serialize(accepted_daa_score, writer)?;
                BorshSerialize::serialize(registry_unit_entries, writer)?;
            }
            TransactionData::Change {
                aggregate_input_value,
                aggregate_output_value,
                transaction,
                payment_value,
                change_value,
                accepted_daa_score,
                registry_unit_entries,
            } => {
                BorshSerialize::serialize(aggregate_input_value, writer)?;
                BorshSerialize::serialize(aggregate_output_value, writer)?;
                BorshSerialize::serialize(transaction, writer)?;
                BorshSerialize::serialize(payment_value, writer)?;
                BorshSerialize::serialize(change_value, writer)?;
                BorshSerialize::serialize(accepted_daa_score, writer)?;
                BorshSerialize::serialize(registry_unit_entries, writer)?;
            }
        }

        Ok(())
    }
}

impl BorshDeserialize for TransactionData {
    fn deserialize_reader<R: std::io::Read>(reader: &mut R) -> IoResult<Self> {
        let StorageHeader { .. } =
            StorageHeader::deserialize_reader(reader)?.try_magic(Self::STORAGE_MAGIC)?.try_version(Self::STORAGE_VERSION)?;

        let kind: TransactionKind = BorshDeserialize::deserialize_reader(reader)?;

        match kind {
            TransactionKind::Reorg => {
                let registry_unit_entries: Vec<RegistryUnitRecord> = BorshDeserialize::deserialize_reader(reader)?;
                let aggregate_input_value: u64 = BorshDeserialize::deserialize_reader(reader)?;
                Ok(TransactionData::Reorg { registry_unit_entries, aggregate_input_value })
            }
            TransactionKind::Incoming => {
                let registry_unit_entries: Vec<RegistryUnitRecord> = BorshDeserialize::deserialize_reader(reader)?;
                let aggregate_input_value: u64 = BorshDeserialize::deserialize_reader(reader)?;
                Ok(TransactionData::Incoming { registry_unit_entries, aggregate_input_value })
            }
            TransactionKind::Stasis => {
                let registry_unit_entries: Vec<RegistryUnitRecord> = BorshDeserialize::deserialize_reader(reader)?;
                let aggregate_input_value: u64 = BorshDeserialize::deserialize_reader(reader)?;
                Ok(TransactionData::Stasis { registry_unit_entries, aggregate_input_value })
            }
            TransactionKind::External => {
                let registry_unit_entries: Vec<RegistryUnitRecord> = BorshDeserialize::deserialize_reader(reader)?;
                let aggregate_input_value: u64 = BorshDeserialize::deserialize_reader(reader)?;
                Ok(TransactionData::External { registry_unit_entries, aggregate_input_value })
            }
            TransactionKind::Batch => {
                let fees: u64 = BorshDeserialize::deserialize_reader(reader)?;
                let aggregate_input_value: u64 = BorshDeserialize::deserialize_reader(reader)?;
                let aggregate_output_value: u64 = BorshDeserialize::deserialize_reader(reader)?;
                let transaction: Transaction = BorshDeserialize::deserialize_reader(reader)?;
                let payment_value: Option<u64> = BorshDeserialize::deserialize_reader(reader)?;
                let change_value: u64 = BorshDeserialize::deserialize_reader(reader)?;
                let accepted_daa_score: Option<u64> = BorshDeserialize::deserialize_reader(reader)?;
                let registry_unit_entries: Vec<RegistryUnitRecord> = BorshDeserialize::deserialize_reader(reader)?;
                Ok(TransactionData::Batch {
                    fees,
                    aggregate_input_value,
                    aggregate_output_value,
                    transaction,
                    payment_value,
                    change_value,
                    accepted_daa_score,
                    registry_unit_entries,
                })
            }
            TransactionKind::Outgoing => {
                let fees: u64 = BorshDeserialize::deserialize_reader(reader)?;
                let aggregate_input_value: u64 = BorshDeserialize::deserialize_reader(reader)?;
                let aggregate_output_value: u64 = BorshDeserialize::deserialize_reader(reader)?;
                let transaction: Transaction = BorshDeserialize::deserialize_reader(reader)?;
                let payment_value: Option<u64> = BorshDeserialize::deserialize_reader(reader)?;
                let change_value: u64 = BorshDeserialize::deserialize_reader(reader)?;
                let accepted_daa_score: Option<u64> = BorshDeserialize::deserialize_reader(reader)?;
                let registry_unit_entries: Vec<RegistryUnitRecord> = BorshDeserialize::deserialize_reader(reader)?;
                Ok(TransactionData::Outgoing {
                    fees,
                    aggregate_input_value,
                    aggregate_output_value,
                    transaction,
                    payment_value,
                    change_value,
                    accepted_daa_score,
                    registry_unit_entries,
                })
            }
            TransactionKind::TransferIncoming => {
                let fees: u64 = BorshDeserialize::deserialize_reader(reader)?;
                let aggregate_input_value: u64 = BorshDeserialize::deserialize_reader(reader)?;
                let aggregate_output_value: u64 = BorshDeserialize::deserialize_reader(reader)?;
                let transaction: Transaction = BorshDeserialize::deserialize_reader(reader)?;
                let payment_value: Option<u64> = BorshDeserialize::deserialize_reader(reader)?;
                let change_value: u64 = BorshDeserialize::deserialize_reader(reader)?;
                let accepted_daa_score: Option<u64> = BorshDeserialize::deserialize_reader(reader)?;
                let registry_unit_entries: Vec<RegistryUnitRecord> = BorshDeserialize::deserialize_reader(reader)?;
                Ok(TransactionData::TransferIncoming {
                    fees,
                    aggregate_input_value,
                    aggregate_output_value,
                    transaction,
                    payment_value,
                    change_value,
                    accepted_daa_score,
                    registry_unit_entries,
                })
            }
            TransactionKind::TransferOutgoing => {
                let fees: u64 = BorshDeserialize::deserialize_reader(reader)?;
                let aggregate_input_value: u64 = BorshDeserialize::deserialize_reader(reader)?;
                let aggregate_output_value: u64 = BorshDeserialize::deserialize_reader(reader)?;
                let transaction: Transaction = BorshDeserialize::deserialize_reader(reader)?;
                let payment_value: Option<u64> = BorshDeserialize::deserialize_reader(reader)?;
                let change_value: u64 = BorshDeserialize::deserialize_reader(reader)?;
                let accepted_daa_score: Option<u64> = BorshDeserialize::deserialize_reader(reader)?;
                let registry_unit_entries: Vec<RegistryUnitRecord> = BorshDeserialize::deserialize_reader(reader)?;
                Ok(TransactionData::TransferOutgoing {
                    fees,
                    aggregate_input_value,
                    aggregate_output_value,
                    transaction,
                    payment_value,
                    change_value,
                    accepted_daa_score,
                    registry_unit_entries,
                })
            }
            TransactionKind::Change => {
                let aggregate_input_value: u64 = BorshDeserialize::deserialize_reader(reader)?;
                let aggregate_output_value: u64 = BorshDeserialize::deserialize_reader(reader)?;
                let transaction: Transaction = BorshDeserialize::deserialize_reader(reader)?;
                let payment_value: Option<u64> = BorshDeserialize::deserialize_reader(reader)?;
                let change_value: u64 = BorshDeserialize::deserialize_reader(reader)?;
                let accepted_daa_score: Option<u64> = BorshDeserialize::deserialize_reader(reader)?;
                let registry_unit_entries: Vec<RegistryUnitRecord> = BorshDeserialize::deserialize_reader(reader)?;
                Ok(TransactionData::Change {
                    aggregate_input_value,
                    aggregate_output_value,
                    transaction,
                    payment_value,
                    change_value,
                    accepted_daa_score,
                    registry_unit_entries,
                })
            }
        }
    }
}
