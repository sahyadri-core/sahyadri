//! WASM bindings for SALHER authorization.

use wasm_bindgen::prelude::*;

// ═══════════════════════════════════════════════════════════════
// SALHER account authorization (wallet secret -> address + authorization payload)
// ═══════════════════════════════════════════════════════════════

/// Derive a 32-byte signatureless Sahyadri address (64-char hex) from a 64-byte secret key (128-char hex).
#[wasm_bindgen]
pub fn derive_signatureless_address_wasm(sk_hex: &str) -> Result<String, JsValue> {
    use salher::hash_suite::Shake256Suite;
    let sk_bytes = hex::decode(sk_hex.trim()).map_err(|e| JsValue::from_str(&format!("invalid sk hex: {e}")))?;
    if sk_bytes.len() < 32 {
        return Err(JsValue::from_str("secret key must be at least 32 bytes (64 hex chars)"));
    }
    let ms = salher::MasterSecret(sk_bytes[..32].try_into().unwrap());
    let id = salher::epoch::keygen_epoch(&Shake256Suite, &ms);
    Ok(hex::encode(id.address))
}

/// Generate a serialized SALHER authorization payload (hex) authorizing `tx_hash_hex`
/// for `sender_addr_hex` using secret key material `sk_hex` at `state_index`.
#[wasm_bindgen]
pub fn prove_signatureless_auth_wasm(sk_hex: &str, sender_addr_hex: &str, tx_hash_hex: &str) -> Result<String, JsValue> {
    use salher::hash_suite::{HashSuite, Shake256Suite};
    let sk_bytes = hex::decode(sk_hex.trim()).map_err(|e| JsValue::from_str(&format!("invalid sk hex: {e}")))?;
    if sk_bytes.len() < 32 {
        return Err(JsValue::from_str("secret key must be at least 32 bytes (64 hex chars)"));
    }
    let addr_bytes = hex::decode(sender_addr_hex.trim()).map_err(|e| JsValue::from_str(&format!("invalid sender_addr hex: {e}")))?;
    let sender_addr: [u8; 32] =
        addr_bytes.try_into().map_err(|_| JsValue::from_str("sender address must be exactly 32 bytes (64 hex chars)"))?;
    let tx_bytes = hex::decode(tx_hash_hex.trim()).map_err(|e| JsValue::from_str(&format!("invalid tx_hash hex: {e}")))?;
    let tx_hash: [u8; 32] = tx_bytes.try_into().map_err(|_| JsValue::from_str("tx_hash must be exactly 32 bytes (64 hex chars)"))?;

    let hasher = Shake256Suite;
    let ms = salher::MasterSecret(sk_bytes[..32].try_into().unwrap());
    let id = salher::epoch::keygen_epoch(&hasher, &ms);
    if id.address != sender_addr {
        return Err(JsValue::from_str("derived SALHER address does not match sender_addr"));
    }
    let mut net_bytes = [0u8; 4];
    hasher.xof(b"SALHER_NET_ID", &[b"sahyadri-mainnet"], &mut net_bytes);
    let net_id = u32::from_le_bytes(net_bytes);
    let (auth_payload, _) = salher::epoch::authorize_epoch(
        &hasher,
        &id,
        &ms,
        net_id,
        salher::params::ActionDomain::PaymentTx,
        0,
        0,
        false,
        &tx_hash,
        50_000,
    )
    .map_err(|e| JsValue::from_str(&format!("SALHER authorization failed: {e:?}")))?;
    Ok(hex::encode(auth_payload.to_bytes()))
}

/// Verify a serialized SALHER authorization payload (hex) against `sender_addr_hex` and `tx_hash_hex`.
#[wasm_bindgen]
pub fn verify_signatureless_auth_wasm(sender_addr_hex: &str, tx_hash_hex: &str, proof_hex: &str) -> Result<bool, JsValue> {
    use salher::hash_suite::{HashSuite, Shake256Suite};
    let addr_bytes = hex::decode(sender_addr_hex.trim()).map_err(|e| JsValue::from_str(&format!("invalid sender_addr hex: {e}")))?;
    let sender_addr: [u8; 32] =
        addr_bytes.try_into().map_err(|_| JsValue::from_str("sender address must be exactly 32 bytes (64 hex chars)"))?;
    let tx_bytes = hex::decode(tx_hash_hex.trim()).map_err(|e| JsValue::from_str(&format!("invalid tx_hash hex: {e}")))?;
    let tx_hash: [u8; 32] = tx_bytes.try_into().map_err(|_| JsValue::from_str("tx_hash must be exactly 32 bytes (64 hex chars)"))?;
    let proof_bytes = hex::decode(proof_hex.trim()).map_err(|e| JsValue::from_str(&format!("invalid payload hex: {e}")))?;
    let payload = salher::epoch::SalherEpochPayload::from_bytes(&proof_bytes, true)
        .map_err(|e| JsValue::from_str(&format!("invalid SALHER epoch payload: {e:?}")))?;

    let hasher = Shake256Suite;
    let mut net_bytes = [0u8; 4];
    hasher.xof(b"SALHER_NET_ID", &[b"sahyadri-mainnet"], &mut net_bytes);
    let net_id = u32::from_le_bytes(net_bytes);
    let genesis = salher::epoch::AccountEpochState::genesis();
    Ok(salher::epoch::verify_epoch(
        &hasher,
        net_id,
        salher::params::ActionDomain::PaymentTx,
        &sender_addr,
        &genesis,
        &tx_hash,
        &payload,
    )
    .is_ok())
}


// ═══════════════════════════════════════════════════════════════
// Full SALHER Post-Quantum WASM API (Dynamic Ratchet + DID + Network Domain)
// ═══════════════════════════════════════════════════════════════

/// Derive a 32-byte SALHER address (64-char hex) from a 32-byte master secret (64-char hex).
#[wasm_bindgen]
pub fn salher_derive_address_wasm(master_secret_hex: &str) -> Result<String, JsValue> {
    use salher::hash_suite::Shake256Suite;
    let sk_bytes = hex::decode(master_secret_hex.trim())
        .map_err(|e| JsValue::from_str(&format!("invalid master_secret hex: {e}")))?;
    let sk_arr: [u8; 32] = sk_bytes
        .try_into()
        .map_err(|_| JsValue::from_str("SALHER master secret must be exactly 32 bytes (64 hex chars)"))?;
    let ms = salher::MasterSecret(sk_arr);
    let id = salher::epoch::keygen_epoch(&Shake256Suite, &ms);
    Ok(hex::encode(id.address))
}

/// Generate a canonical SALHER authorization payload (hex) for arbitrary signing bytes
/// at any ratchet `state_index`, `network_domain` (e.g. "sahyadri-mainnet", "sahyadri-devnet", "csm"),
/// and `action_domain` ("payment" | "did").
#[wasm_bindgen]
pub fn salher_authorize_wasm(
    master_secret_hex: &str,
    sender_addr_hex: &str,
    signing_bytes_hex: &str,
    state_index: u64,
    network_domain: &str,
    action_domain: &str,
) -> Result<String, JsValue> {
    use salher::hash_suite::{HashSuite, Shake256Suite};

    let sk_bytes = hex::decode(master_secret_hex.trim())
        .map_err(|e| JsValue::from_str(&format!("invalid master_secret hex: {e}")))?;
    let sk_arr: [u8; 32] = sk_bytes
        .try_into()
        .map_err(|_| JsValue::from_str("SALHER master secret must be exactly 32 bytes (64 hex chars)"))?;

    let addr_bytes = hex::decode(sender_addr_hex.trim())
        .map_err(|e| JsValue::from_str(&format!("invalid sender_addr hex: {e}")))?;
    let sender_addr: [u8; 32] = addr_bytes
        .try_into()
        .map_err(|_| JsValue::from_str("sender address must be exactly 32 bytes (64 hex chars)"))?;

    let signing_bytes = hex::decode(signing_bytes_hex.trim())
        .map_err(|e| JsValue::from_str(&format!("invalid signing_bytes hex: {e}")))?;

    let domain = match action_domain.trim().to_ascii_lowercase().as_str() {
        "payment" | "payment_tx" | "salher_tx" => salher::params::ActionDomain::PaymentTx,
        "did" | "did_update" => salher::params::ActionDomain::DidUpdate,
        other => return Err(JsValue::from_str(&format!("unsupported action_domain: {other}"))),
    };

    let hasher = Shake256Suite;
    let ms = salher::MasterSecret(sk_arr);
    let id = salher::epoch::keygen_epoch(&hasher, &ms);
    if id.address != sender_addr {
        return Err(JsValue::from_str("derived SALHER address does not match sender_addr"));
    }

    let mut net_bytes = [0u8; 4];
    hasher.xof(b"SALHER_NET_ID", &[network_domain.trim().as_bytes()], &mut net_bytes);
    let net_id = u32::from_le_bytes(net_bytes);

    let slots = salher::params::EPOCH_SLOTS as u64;
    let epoch = state_index / slots;
    let slot = (state_index % slots) as u8;
    let (auth_payload, _) = salher::epoch::authorize_epoch(
        &hasher,
        &id,
        &ms,
        net_id,
        domain,
        epoch,
        slot,
        false,
        &signing_bytes,
        50_000,
    )
    .map_err(|e| JsValue::from_str(&format!("SALHER authorization failed: {e:?}")))?;

    Ok(hex::encode(auth_payload.to_bytes()))
}

/// Verify a canonical SALHER authorization payload (hex) against on-chain `(state_index, onchain_comm_hex)`.
#[wasm_bindgen]
pub fn salher_verify_wasm(
    sender_addr_hex: &str,
    signing_bytes_hex: &str,
    proof_hex: &str,
    state_index: u64,
    onchain_comm_hex: Option<String>,
    network_domain: &str,
    action_domain: &str,
) -> Result<bool, JsValue> {
    use salher::hash_suite::{HashSuite, Shake256Suite};

    let addr_bytes = hex::decode(sender_addr_hex.trim())
        .map_err(|e| JsValue::from_str(&format!("invalid sender_addr hex: {e}")))?;
    let sender_addr: [u8; 32] = addr_bytes
        .try_into()
        .map_err(|_| JsValue::from_str("sender address must be exactly 32 bytes (64 hex chars)"))?;

    let signing_bytes = hex::decode(signing_bytes_hex.trim())
        .map_err(|e| JsValue::from_str(&format!("invalid signing_bytes hex: {e}")))?;

    let proof_bytes = hex::decode(proof_hex.trim())
        .map_err(|e| JsValue::from_str(&format!("invalid payload hex: {e}")))?;
    let slots = salher::params::EPOCH_SLOTS as u64;
    let epoch = state_index / slots;
    let payload = salher::epoch::SalherEpochPayload::from_bytes(&proof_bytes, epoch == 0)
        .map_err(|e| JsValue::from_str(&format!("invalid SALHER epoch payload: {e:?}")))?;

    let onchain_comm: Option<[u8; 32]> = match onchain_comm_hex.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(hex_str) => {
            let bytes = hex::decode(hex_str)
                .map_err(|e| JsValue::from_str(&format!("invalid onchain_comm hex: {e}")))?;
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| JsValue::from_str("onchain_comm must be exactly 32 bytes (64 hex chars)"))?;
            Some(arr)
        }
        None => None,
    };

    let domain = match action_domain.trim().to_ascii_lowercase().as_str() {
        "payment" | "payment_tx" | "salher_tx" => salher::params::ActionDomain::PaymentTx,
        "did" | "did_update" => salher::params::ActionDomain::DidUpdate,
        other => return Err(JsValue::from_str(&format!("unsupported action_domain: {other}"))),
    };

    let hasher = Shake256Suite;
    let mut net_bytes = [0u8; 4];
    hasher.xof(b"SALHER_NET_ID", &[network_domain.trim().as_bytes()], &mut net_bytes);
    let net_id = u32::from_le_bytes(net_bytes);

    let epoch_state = salher::epoch::AccountEpochState {
        epoch,
        epoch_root: onchain_comm,
        used_bitmap: 0,
    };
    Ok(salher::epoch::verify_epoch(
        &hasher,
        net_id,
        domain,
        &sender_addr,
        &epoch_state,
        &signing_bytes,
        &payload,
    )
    .is_ok())
}
