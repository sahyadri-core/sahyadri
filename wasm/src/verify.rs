//! WASM bindings for SARAS authorization.

use wasm_bindgen::prelude::*;

// ═══════════════════════════════════════════════════════════════
// SARAS account authorization (wallet secret -> address + authorization payload)
// ═══════════════════════════════════════════════════════════════

/// Derive a 32-byte signatureless Sahyadri address (64-char hex) from a 64-byte secret key (128-char hex).
#[wasm_bindgen]
pub fn derive_signatureless_address_wasm(sk_hex: &str) -> Result<String, JsValue> {
    use saras::hash_suite::Shake256Suite;
    let sk_bytes = hex::decode(sk_hex.trim()).map_err(|e| JsValue::from_str(&format!("invalid sk hex: {e}")))?;
    if sk_bytes.len() < 32 {
        return Err(JsValue::from_str("secret key must be at least 32 bytes (64 hex chars)"));
    }
    let ms = saras::MasterSecret(sk_bytes[..32].try_into().unwrap());
    let id = saras::epoch::keygen_epoch(&Shake256Suite, &ms);
    Ok(hex::encode(id.address))
}

/// Generate a serialized SARAS authorization payload (hex) authorizing `tx_hash_hex`
/// for `sender_addr_hex` using secret key material `sk_hex` at `state_index`.
#[wasm_bindgen]
pub fn prove_signatureless_auth_wasm(sk_hex: &str, sender_addr_hex: &str, tx_hash_hex: &str) -> Result<String, JsValue> {
    use saras::hash_suite::{HashSuite, Shake256Suite};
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
    let ms = saras::MasterSecret(sk_bytes[..32].try_into().unwrap());
    let id = saras::epoch::keygen_epoch(&hasher, &ms);
    if id.address != sender_addr {
        return Err(JsValue::from_str("derived SARAS address does not match sender_addr"));
    }
    let mut net_bytes = [0u8; 4];
    hasher.xof(b"SARAS_NET_ID", &[b"sahyadri-mainnet"], &mut net_bytes);
    let net_id = u32::from_le_bytes(net_bytes);
    let (auth_payload, _) = saras::epoch::authorize_epoch(
        &hasher,
        &id,
        &ms,
        net_id,
        saras::params::ActionDomain::PaymentTx,
        0,
        0,
        false,
        &tx_hash,
        50_000,
    )
    .map_err(|e| JsValue::from_str(&format!("SARAS authorization failed: {e:?}")))?;
    Ok(hex::encode(auth_payload.to_bytes()))
}

/// Verify a serialized SARAS authorization payload (hex) against `sender_addr_hex` and `tx_hash_hex`.
#[wasm_bindgen]
pub fn verify_signatureless_auth_wasm(sender_addr_hex: &str, tx_hash_hex: &str, proof_hex: &str) -> Result<bool, JsValue> {
    use saras::hash_suite::{HashSuite, Shake256Suite};
    let addr_bytes = hex::decode(sender_addr_hex.trim()).map_err(|e| JsValue::from_str(&format!("invalid sender_addr hex: {e}")))?;
    let sender_addr: [u8; 32] =
        addr_bytes.try_into().map_err(|_| JsValue::from_str("sender address must be exactly 32 bytes (64 hex chars)"))?;
    let tx_bytes = hex::decode(tx_hash_hex.trim()).map_err(|e| JsValue::from_str(&format!("invalid tx_hash hex: {e}")))?;
    let tx_hash: [u8; 32] = tx_bytes.try_into().map_err(|_| JsValue::from_str("tx_hash must be exactly 32 bytes (64 hex chars)"))?;
    let proof_bytes = hex::decode(proof_hex.trim()).map_err(|e| JsValue::from_str(&format!("invalid payload hex: {e}")))?;
    let payload = saras::epoch::SarasEpochPayload::from_bytes(&proof_bytes, true)
        .map_err(|e| JsValue::from_str(&format!("invalid SARAS epoch payload: {e:?}")))?;

    let hasher = Shake256Suite;
    let mut net_bytes = [0u8; 4];
    hasher.xof(b"SARAS_NET_ID", &[b"sahyadri-mainnet"], &mut net_bytes);
    let net_id = u32::from_le_bytes(net_bytes);
    let genesis = saras::epoch::AccountEpochState::genesis();
    Ok(saras::epoch::verify_epoch(
        &hasher,
        net_id,
        saras::params::ActionDomain::PaymentTx,
        &sender_addr,
        &genesis,
        &tx_hash,
        &payload,
    )
    .is_ok())
}


// ═══════════════════════════════════════════════════════════════
// Full SARAS Post-Quantum WASM API (Dynamic Ratchet + DID + Network Domain)
// ═══════════════════════════════════════════════════════════════

/// Derive a 32-byte SARAS address (64-char hex) from a 32-byte master secret (64-char hex).
#[wasm_bindgen]
pub fn saras_derive_address_wasm(master_secret_hex: &str) -> Result<String, JsValue> {
    use saras::hash_suite::Shake256Suite;
    let sk_bytes = hex::decode(master_secret_hex.trim())
        .map_err(|e| JsValue::from_str(&format!("invalid master_secret hex: {e}")))?;
    let sk_arr: [u8; 32] = sk_bytes
        .try_into()
        .map_err(|_| JsValue::from_str("SARAS master secret must be exactly 32 bytes (64 hex chars)"))?;
    let ms = saras::MasterSecret(sk_arr);
    let id = saras::epoch::keygen_epoch(&Shake256Suite, &ms);
    Ok(hex::encode(id.address))
}

/// Generate a canonical SARAS authorization payload (hex) for arbitrary signing bytes
/// at any ratchet `state_index`, `network_domain` (e.g. "sahyadri-mainnet", "sahyadri-devnet", "csm"),
/// and `action_domain` ("payment" | "did").
#[wasm_bindgen]
pub fn saras_authorize_wasm(
    master_secret_hex: &str,
    sender_addr_hex: &str,
    signing_bytes_hex: &str,
    state_index: u64,
    network_domain: &str,
    action_domain: &str,
) -> Result<String, JsValue> {
    use saras::hash_suite::{HashSuite, Shake256Suite};

    let sk_bytes = hex::decode(master_secret_hex.trim())
        .map_err(|e| JsValue::from_str(&format!("invalid master_secret hex: {e}")))?;
    let sk_arr: [u8; 32] = sk_bytes
        .try_into()
        .map_err(|_| JsValue::from_str("SARAS master secret must be exactly 32 bytes (64 hex chars)"))?;

    let addr_bytes = hex::decode(sender_addr_hex.trim())
        .map_err(|e| JsValue::from_str(&format!("invalid sender_addr hex: {e}")))?;
    let sender_addr: [u8; 32] = addr_bytes
        .try_into()
        .map_err(|_| JsValue::from_str("sender address must be exactly 32 bytes (64 hex chars)"))?;

    let signing_bytes = hex::decode(signing_bytes_hex.trim())
        .map_err(|e| JsValue::from_str(&format!("invalid signing_bytes hex: {e}")))?;

    let domain = match action_domain.trim().to_ascii_lowercase().as_str() {
        "payment" | "payment_tx" | "flash_tx" => saras::params::ActionDomain::PaymentTx,
        "did" | "did_update" => saras::params::ActionDomain::DidUpdate,
        other => return Err(JsValue::from_str(&format!("unsupported action_domain: {other}"))),
    };

    let hasher = Shake256Suite;
    let ms = saras::MasterSecret(sk_arr);
    let id = saras::epoch::keygen_epoch(&hasher, &ms);
    if id.address != sender_addr {
        return Err(JsValue::from_str("derived SARAS address does not match sender_addr"));
    }

    let mut net_bytes = [0u8; 4];
    hasher.xof(b"SARAS_NET_ID", &[network_domain.trim().as_bytes()], &mut net_bytes);
    let net_id = u32::from_le_bytes(net_bytes);

    let slots = saras::params::EPOCH_SLOTS as u64;
    let epoch = state_index / slots;
    let slot = (state_index % slots) as u8;
    let (auth_payload, _) = saras::epoch::authorize_epoch(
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
    .map_err(|e| JsValue::from_str(&format!("SARAS authorization failed: {e:?}")))?;

    Ok(hex::encode(auth_payload.to_bytes()))
}

/// Verify a canonical SARAS authorization payload (hex) against on-chain `(state_index, onchain_comm_hex)`.
#[wasm_bindgen]
pub fn saras_verify_wasm(
    sender_addr_hex: &str,
    signing_bytes_hex: &str,
    proof_hex: &str,
    state_index: u64,
    onchain_comm_hex: Option<String>,
    network_domain: &str,
    action_domain: &str,
) -> Result<bool, JsValue> {
    use saras::hash_suite::{HashSuite, Shake256Suite};

    let addr_bytes = hex::decode(sender_addr_hex.trim())
        .map_err(|e| JsValue::from_str(&format!("invalid sender_addr hex: {e}")))?;
    let sender_addr: [u8; 32] = addr_bytes
        .try_into()
        .map_err(|_| JsValue::from_str("sender address must be exactly 32 bytes (64 hex chars)"))?;

    let signing_bytes = hex::decode(signing_bytes_hex.trim())
        .map_err(|e| JsValue::from_str(&format!("invalid signing_bytes hex: {e}")))?;

    let proof_bytes = hex::decode(proof_hex.trim())
        .map_err(|e| JsValue::from_str(&format!("invalid payload hex: {e}")))?;
    let slots = saras::params::EPOCH_SLOTS as u64;
    let epoch = state_index / slots;
    let payload = saras::epoch::SarasEpochPayload::from_bytes(&proof_bytes, epoch == 0)
        .map_err(|e| JsValue::from_str(&format!("invalid SARAS epoch payload: {e:?}")))?;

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
        "payment" | "payment_tx" | "flash_tx" => saras::params::ActionDomain::PaymentTx,
        "did" | "did_update" => saras::params::ActionDomain::DidUpdate,
        other => return Err(JsValue::from_str(&format!("unsupported action_domain: {other}"))),
    };

    let hasher = Shake256Suite;
    let mut net_bytes = [0u8; 4];
    hasher.xof(b"SARAS_NET_ID", &[network_domain.trim().as_bytes()], &mut net_bytes);
    let net_id = u32::from_le_bytes(net_bytes);

    let epoch_state = saras::epoch::AccountEpochState {
        epoch,
        epoch_root: onchain_comm,
        used_bitmap: 0,
    };
    Ok(saras::epoch::verify_epoch(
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


// ═══════════════════════════════════════════════════════════════
// Dhara O(1) Epoch Terminal (DHET) Light Client Verifier (NIST Cat 5+)
// ═══════════════════════════════════════════════════════════════

std::thread_local! {
    static LIGHT_DHET_VERIFIER: std::cell::RefCell<Option<sahyadri_dhara::epoch_terminal::LightEpochVerifier>> =
        const { std::cell::RefCell::new(None) };
}

/// Inspect a serialized `DHET` (Dhara Epoch Terminal) blob without full verification.
/// Returns JSON with epoch_index, tip_step_count, blue_work, and hex hashes/roots.
#[wasm_bindgen]
pub fn inspect_dhet_wasm(dhet_bytes: &[u8]) -> Result<String, JsValue> {
    use sahyadri_dhara::epoch_terminal::decode_epoch_terminal;
    use sahyadri_dhara::poseidon2::fp4_to_bytes32;

    let term = decode_epoch_terminal(dhet_bytes)
        .map_err(|e| JsValue::from_str(&format!("invalid DHET bytes: {e}")))?;
    let x = &term.epoch_pub_inputs;

    let genesis_hash = hex::encode(fp4_to_bytes32(&x[5..9].try_into().unwrap()));
    let genesis_root = hex::encode(fp4_to_bytes32(&x[9..13].try_into().unwrap()));
    let tip_block_hash = hex::encode(fp4_to_bytes32(&x[21..25].try_into().unwrap()));
    let state_root = hex::encode(fp4_to_bytes32(&x[25..29].try_into().unwrap()));
    let dag_root = hex::encode(fp4_to_bytes32(&x[29..33].try_into().unwrap()));
    let epoch_index = x[33].0;
    let tip_step_count = x[34].0;
    let blue_work = x[35].0;

    Ok(format!(
        "{{\"epochIndex\":{epoch_index},\"tipStepCount\":{tip_step_count},\"blueWork\":{blue_work},\"genesisHashHex\":\"{genesis_hash}\",\"genesisRootHex\":\"{genesis_root}\",\"tipBlockHashHex\":\"{tip_block_hash}\",\"stateRootHex\":\"{state_root}\",\"dagRootHex\":\"{dag_root}\",\"wireBytes\":{}}}",
        dhet_bytes.len()
    ))
}

/// Trustless O(1) verification of a serialized `DHET` (Dhara Epoch Terminal) proof
/// against trusted `expected_genesis_hash_hex` and `expected_genesis_root_hex`.
#[wasm_bindgen]
pub fn verify_dhet_wasm(
    dhet_bytes: &[u8],
    expected_genesis_hash_hex: &str,
    expected_genesis_root_hex: &str,
) -> Result<bool, JsValue> {
    use sahyadri_dhara::epoch_terminal::{decode_epoch_terminal, LightEpochVerifier};
    use sahyadri_dhara::params::DEFAULT_KAPPA;
    use sahyadri_dhara::poseidon2::bytes32_to_fp4;

    let gh_bytes = hex::decode(expected_genesis_hash_hex.trim())
        .map_err(|e| JsValue::from_str(&format!("invalid genesis_hash hex: {e}")))?;
    let gh_arr: [u8; 32] = gh_bytes
        .try_into()
        .map_err(|_| JsValue::from_str("genesis_hash must be 32 bytes (64 hex chars)"))?;

    let gr_bytes = hex::decode(expected_genesis_root_hex.trim())
        .map_err(|e| JsValue::from_str(&format!("invalid genesis_root hex: {e}")))?;
    let gr_arr: [u8; 32] = gr_bytes
        .try_into()
        .map_err(|_| JsValue::from_str("genesis_root must be 32 bytes (64 hex chars)"))?;

    let term = decode_epoch_terminal(dhet_bytes)
        .map_err(|e| JsValue::from_str(&format!("invalid DHET bytes: {e}")))?;

    let expected_gh = bytes32_to_fp4(&gh_arr);
    let expected_gr = bytes32_to_fp4(&gr_arr);

    let res = LIGHT_DHET_VERIFIER.with(|cell| {
        let mut slot = cell.borrow_mut();
        let verifier = slot.get_or_insert_with(|| LightEpochVerifier::with_kappa(DEFAULT_KAPPA));
        verifier.verify(expected_gh, expected_gr, &term)
    });

    match res {
        Ok(()) => Ok(true),
        Err(e) => Err(JsValue::from_str(&format!("DHET verification failed: {e}"))),
    }
}
