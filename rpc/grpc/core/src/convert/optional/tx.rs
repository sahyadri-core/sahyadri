use crate::sahyadri_wire;
use crate::{from, try_from};
use sahyadri_rpc_core::{FromRpcHex, RpcAddress, RpcError, RpcResult, RpcScriptClass, RpcSubnetworkId, ToRpcHex};
use std::str::FromStr;

// ----------------------------------------------------------------------------
// rpc_core to sahyadri_wire
// ----------------------------------------------------------------------------

from!(item: &sahyadri_rpc_core::RpcOptionalTransaction, sahyadri_wire::RpcOptionalTransaction, {
    Self {
        version: item.version.map(|x| x.into()),
        inputs: item.inputs.iter().map(sahyadri_wire::RpcOptionalTransactionInput::from).collect(),
        outputs: item.outputs.iter().map(sahyadri_wire::RpcOptionalTransactionOutput::from).collect(),
        lock_time: item.lock_time,
        subnetwork_id: item.subnetwork_id.as_ref().map(|x| x.to_string()),
        gas: item.gas,
        payload: item.payload.as_ref().map(|x| x.to_rpc_hex()),
        mass: item.mass,
        verbose_data: item.verbose_data.as_ref().map(|x| x.into()),
    }
});

from!(item: &sahyadri_rpc_core::RpcOptionalTransactionInput, sahyadri_wire::RpcOptionalTransactionInput, {
    Self {
        previous_outpoint: item.previous_outpoint.as_ref().map(|x| x.into()),
        signature_script: item.signature_script.as_ref().map(|x| x.to_rpc_hex()),
        sequence: item.sequence,
        sig_op_count: item.sig_op_count.map(|x| x.into()),
        verbose_data: item.verbose_data.as_ref().map(|x| x.into()),
    }
});

from!(item: &sahyadri_rpc_core::RpcOptionalTransactionOutput, sahyadri_wire::RpcOptionalTransactionOutput, {
    Self {
        value: item.value,
        script_public_key: item.script_public_key.as_ref().map(|x| x.into()),
        verbose_data: item.verbose_data.as_ref().map(|x| x.into()),
    }
});

from!(item: &sahyadri_rpc_core::RpcOptionalRegistryRef, sahyadri_wire::RpcOptionalRegistryRef, {
    Self {
        transaction_id: item.transaction_id.map(|x| x.to_string()),
        index: item.index,
    }
});

from!(item: &sahyadri_rpc_core::RpcOptionalTransactionVerboseData, sahyadri_wire::RpcOptionalTransactionVerboseData, {
    Self {
        transaction_id: item.transaction_id.map(|v| v.to_string()),
        hash: item.hash.map(|v| v.to_string()),
        compute_mass: item.compute_mass,
        block_hash: item.block_hash.map(|v| v.to_string()),
        block_time: item.block_time,
    }
});

from!(item: &sahyadri_rpc_core::RpcOptionalTransactionInputVerboseData, sahyadri_wire::RpcOptionalTransactionInputVerboseData, {
    Self {
        registry_unit_entry: item.registry_unit_entry.as_ref().map(|x| x.into()),
    }
});

from!(item: &sahyadri_rpc_core::RpcOptionalTransactionOutputVerboseData, sahyadri_wire::RpcOptionalTransactionOutputVerboseData, {
    Self {
        script_public_key_type: item.script_public_key_type.as_ref().map(|x| x.to_string()),
        script_public_key_address: item.script_public_key_address.as_ref().map(|x| x.to_string()),
    }
});

from!(item: &sahyadri_rpc_core::RpcOptionalRegistryUnit, sahyadri_wire::RpcOptionalRegistryUnit, {
    Self {
        amount: item.amount,
        script_public_key: item.script_public_key.as_ref().map(|x| x.into()),
        block_daa_score: item.block_daa_score,
        is_coinbase: item.is_coinbase,
        verbose_data: item.verbose_data.as_ref().map(|x| x.into()),
    }
});

from!(item: &sahyadri_rpc_core::RpcOptionalRegistryUnitVerboseData, sahyadri_wire::RpcOptionalRegistryUnitVerboseData, {
    Self {
        script_public_key_type: item.script_public_key_type.as_ref().map(|x| x.to_string()),
        script_public_key_address: item.script_public_key_address.as_ref().map(|x| x.to_string()),
    }
});

// ----------------------------------------------------------------------------
// sahyadri_wire to rpc_core
// ----------------------------------------------------------------------------

try_from!(item: &sahyadri_wire::RpcOptionalTransaction, sahyadri_rpc_core::RpcOptionalTransaction, {
    Self {
        version: item.version.map(|x| x as u16),
        inputs: item.inputs.iter().map(sahyadri_rpc_core::RpcOptionalTransactionInput::try_from).collect::<RpcResult<_>>()?,
        outputs: item.outputs.iter().map(sahyadri_rpc_core::RpcOptionalTransactionOutput::try_from).collect::<RpcResult<_>>()?,
        lock_time: item.lock_time,
        subnetwork_id: item.subnetwork_id.as_ref().map(|x| RpcSubnetworkId::from_str(x)).transpose()?,
        gas: item.gas,
        payload: item.payload.as_ref().map(|x| Vec::from_rpc_hex(x)).transpose()?,
        mass: item.mass,
        verbose_data: item.verbose_data.as_ref().map(sahyadri_rpc_core::RpcOptionalTransactionVerboseData::try_from).transpose()?,
    }
});

try_from!(item: &sahyadri_wire::RpcOptionalTransactionInput, sahyadri_rpc_core::RpcOptionalTransactionInput, {
    Self {
        previous_outpoint: item.previous_outpoint.as_ref().map(sahyadri_rpc_core::RpcOptionalRegistryRef::try_from).transpose()?,
        signature_script: item.signature_script.as_ref().map(|x| Vec::from_rpc_hex(x)).transpose()?,
        sequence: item.sequence,
        sig_op_count: item.sig_op_count.map(|x| x as u8),
        verbose_data: item.verbose_data.as_ref().map(sahyadri_rpc_core::RpcOptionalTransactionInputVerboseData::try_from).transpose()?,
    }
});

try_from!(item: &sahyadri_wire::RpcOptionalTransactionOutput, sahyadri_rpc_core::RpcOptionalTransactionOutput, {
    Self {
        value: item.value,
        script_public_key: item.script_public_key.as_ref().map(sahyadri_rpc_core::RpcScriptPublicKey::try_from).transpose()?,
        verbose_data: item.verbose_data.as_ref().map(sahyadri_rpc_core::RpcOptionalTransactionOutputVerboseData::try_from).transpose()?,
    }
});

try_from!(item: &sahyadri_wire::RpcOptionalRegistryRef, sahyadri_rpc_core::RpcOptionalRegistryRef, {
    Self {
        transaction_id: item.transaction_id.as_ref().map(|x| sahyadri_rpc_core::RpcHash::from_str(x)).transpose()?,
        index: item.index,
    }
});

try_from!(item: &sahyadri_wire::RpcOptionalTransactionVerboseData, sahyadri_rpc_core::RpcOptionalTransactionVerboseData, {
    Self {
        transaction_id: item.transaction_id.as_ref().map(|x| sahyadri_rpc_core::RpcHash::from_str(x)).transpose()?,
        hash: item.hash.as_ref().map(|x| sahyadri_rpc_core::RpcHash::from_str(x)).transpose()?,
        compute_mass: item.compute_mass,
        block_hash: item.block_hash.as_ref().map(|x| sahyadri_rpc_core::RpcHash::from_str(x)).transpose()?,
        block_time: item.block_time,
    }
});

try_from!(item: &sahyadri_wire::RpcOptionalTransactionInputVerboseData, sahyadri_rpc_core::RpcOptionalTransactionInputVerboseData, {
    Self {
        registry_unit_entry: item.registry_unit_entry.as_ref().map(sahyadri_rpc_core::RpcOptionalRegistryUnit::try_from).transpose()?,
    }
});

try_from!(item: &sahyadri_wire::RpcOptionalTransactionOutputVerboseData, sahyadri_rpc_core::RpcOptionalTransactionOutputVerboseData, {
    Self {
        script_public_key_type: item.script_public_key_type.as_ref().map(|x| RpcScriptClass::from_str(x)).transpose()?,
        script_public_key_address: item.script_public_key_address.as_ref().map(|x| RpcAddress::try_from(x.as_str())).transpose()?,
    }
});

try_from!(item: &sahyadri_wire::RpcOptionalRegistryUnit, sahyadri_rpc_core::RpcOptionalRegistryUnit, {
    Self {
        amount: item.amount,
        script_public_key: item.script_public_key.as_ref().map(|x| x.try_into()).transpose()?,
        block_daa_score: item.block_daa_score,
        is_coinbase: item.is_coinbase,
        verbose_data: item.verbose_data.as_ref().map(|x| x.try_into()).transpose()?,
    }
});

try_from!(item: &sahyadri_wire::RpcOptionalRegistryUnitVerboseData, sahyadri_rpc_core::RpcOptionalRegistryUnitVerboseData, {
    Self {
        script_public_key_type: item.script_public_key_type.as_ref().map(|x| RpcScriptClass::from_str(x)).transpose()?,
        script_public_key_address: item.script_public_key_address.as_ref().map(|x| RpcAddress::try_from(x.as_str())).transpose()?,
    }
});
