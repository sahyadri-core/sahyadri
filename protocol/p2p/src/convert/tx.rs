use super::{error::ConversionError, option::TryIntoOptionEx};
use crate::pb as sahyadri_wire;
use sahyadri_consensus_core::{
    subnets::SubnetworkId,
    tx::{RegistryRef, RegistryUnit, ScriptPublicKey, Transaction, TransactionId, TransactionInput, TransactionOutput},
};
use sahyadri_hashes::Hash;

// ----------------------------------------------------------------------------
// consensus_core to sahyadri_wire
// ----------------------------------------------------------------------------

impl From<Hash> for sahyadri_wire::TransactionId {
    fn from(hash: Hash) -> Self {
        Self { bytes: Vec::from(hash.as_bytes()) }
    }
}

impl From<&Hash> for sahyadri_wire::TransactionId {
    fn from(hash: &Hash) -> Self {
        Self { bytes: Vec::from(hash.as_bytes()) }
    }
}

impl From<&SubnetworkId> for sahyadri_wire::SubnetworkId {
    fn from(id: &SubnetworkId) -> Self {
        Self { bytes: Vec::from(<SubnetworkId as AsRef<[u8]>>::as_ref(id)) }
    }
}

impl From<&RegistryRef> for sahyadri_wire::Outpoint {
    fn from(outpoint: &RegistryRef) -> Self {
        Self { transaction_id: Some(outpoint.transaction_id.into()), index: outpoint.index }
    }
}

impl From<&ScriptPublicKey> for sahyadri_wire::ScriptPublicKey {
    fn from(script_public_key: &ScriptPublicKey) -> Self {
        Self { script: script_public_key.script().to_vec(), version: script_public_key.version() as u32 }
    }
}

impl From<&TransactionInput> for sahyadri_wire::TransactionInput {
    fn from(input: &TransactionInput) -> Self {
        Self {
            previous_outpoint: Some((&input.previous_outpoint).into()),
            signature_script: input.signature_script.clone(),
            sequence: input.sequence,
            sig_op_count: input.sig_op_count as u32,
        }
    }
}

impl From<&TransactionOutput> for sahyadri_wire::TransactionOutput {
    fn from(output: &TransactionOutput) -> Self {
        Self { value: output.value, script_public_key: Some((&output.script_public_key).into()) }
    }
}

impl From<&Transaction> for sahyadri_wire::TransactionMessage {
    fn from(tx: &Transaction) -> Self {
        Self {
            version: tx.version as u32,
            inputs: tx.inputs.iter().map(|input| input.into()).collect(),
            outputs: tx.outputs.iter().map(|output| output.into()).collect(),
            lock_time: tx.lock_time,
            subnetwork_id: Some((&tx.subnetwork_id).into()),
            gas: tx.gas,
            payload: tx.payload.clone(),
            mass: tx.mass(),
        }
    }
}

// ----------------------------------------------------------------------------
// sahyadri_wire to consensus_core
// ----------------------------------------------------------------------------

impl TryFrom<sahyadri_wire::TransactionId> for TransactionId {
    type Error = ConversionError;

    fn try_from(value: sahyadri_wire::TransactionId) -> Result<Self, Self::Error> {
        Ok(Self::from_bytes(value.bytes.as_slice().try_into()?))
    }
}

impl TryFrom<sahyadri_wire::Outpoint> for RegistryRef {
    type Error = ConversionError;

    fn try_from(item: sahyadri_wire::Outpoint) -> Result<Self, Self::Error> {
        Ok(Self::new(item.transaction_id.try_into_ex()?, item.index))
    }
}

impl TryFrom<sahyadri_wire::ScriptPublicKey> for ScriptPublicKey {
    type Error = ConversionError;

    fn try_from(value: sahyadri_wire::ScriptPublicKey) -> Result<Self, Self::Error> {
        Ok(Self::from_vec(value.version.try_into()?, value.script))
    }
}

impl TryFrom<sahyadri_wire::RegistryUnit> for RegistryUnit {
    type Error = ConversionError;

    fn try_from(value: sahyadri_wire::RegistryUnit) -> Result<Self, Self::Error> {
        Ok(Self::new(value.amount, value.script_public_key.try_into_ex()?, value.block_daa_score, value.is_coinbase))
    }
}

impl TryFrom<sahyadri_wire::OutpointAndRegistryUnitPair> for (RegistryRef, RegistryUnit) {
    type Error = ConversionError;

    fn try_from(value: sahyadri_wire::OutpointAndRegistryUnitPair) -> Result<Self, Self::Error> {
        Ok((value.outpoint.try_into_ex()?, value.registry_unit_entry.try_into_ex()?))
    }
}

impl TryFrom<sahyadri_wire::TransactionInput> for TransactionInput {
    type Error = ConversionError;

    fn try_from(value: sahyadri_wire::TransactionInput) -> Result<Self, Self::Error> {
        Ok(Self::new(value.previous_outpoint.try_into_ex()?, value.signature_script, value.sequence, value.sig_op_count.try_into()?))
    }
}

impl TryFrom<sahyadri_wire::TransactionOutput> for TransactionOutput {
    type Error = ConversionError;

    fn try_from(output: sahyadri_wire::TransactionOutput) -> Result<Self, Self::Error> {
        Ok(Self::new(output.value, output.script_public_key.try_into_ex()?))
    }
}

impl TryFrom<sahyadri_wire::TransactionMessage> for Transaction {
    type Error = ConversionError;

    fn try_from(tx: sahyadri_wire::TransactionMessage) -> Result<Self, Self::Error> {
        let transaction = Self::new(
            tx.version.try_into()?,
            tx.inputs.into_iter().map(|i| i.try_into()).collect::<Result<Vec<TransactionInput>, Self::Error>>()?,
            tx.outputs.into_iter().map(|i| i.try_into()).collect::<Result<Vec<TransactionOutput>, Self::Error>>()?,
            tx.lock_time,
            tx.subnetwork_id.try_into_ex()?,
            tx.gas,
            tx.payload,
        );
        transaction.set_mass(tx.mass);
        Ok(transaction)
    }
}
