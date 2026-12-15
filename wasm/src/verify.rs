//! WASM bindings for SALHER authorization.

use wasm_bindgen::prelude::*;
<<<<<<< Updated upstream
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::Goldilocks;

use sahyadri_plonky3::config::build_stark_config;
use sahyadri_plonky3::smt_stark::{
    verify_smt_state,
    prove::SmtStateProof,
};

// ═══════════════════════════════════════════════════════════════
// SMT proof verification (existing)
// ═══════════════════════════════════════════════════════════════

/// Verify an SMT inclusion proof against a trusted state root.
/// Returns the account value (first limb) on success.
#[wasm_bindgen]
pub fn verify_smt_proof(
    state_root_hex: &str,
    account_key_hex: &str,
    proof_bytes: &[u8],
) -> Result<String, JsValue> {
    let root_bytes = hex::decode(state_root_hex)
        .map_err(|e| JsValue::from_str(&format!("invalid root hex: {e}")))?;
    if root_bytes.len() != 32 {
        return Err(JsValue::from_str("root must be 32 bytes"));
    }
    let root_limbs = bytes_to_limbs(&root_bytes);

    let key_bytes = hex::decode(account_key_hex)
        .map_err(|e| JsValue::from_str(&format!("invalid key hex: {e}")))?;
    if key_bytes.len() != 32 {
        return Err(JsValue::from_str("key must be 32 bytes"));
    }
    let key_limbs = bytes_to_limbs(&key_bytes);

    let proof: SmtStateProof = bincode::deserialize(proof_bytes)
        .map_err(|e| JsValue::from_str(&format!("invalid proof bytes: {e}")))?;

    if proof.public.root != root_limbs {
        return Err(JsValue::from_str("proof root does not match trusted header"));
    }
    if proof.public.key != key_limbs {
        return Err(JsValue::from_str("proof key does not match requested account"));
    }

    let config = build_stark_config();
    verify_smt_state(&config, &proof)
        .map_err(|e| JsValue::from_str(&format!("verification failed: {e}")))?;

    Ok(format!("{}", proof.public.value[0].as_canonical_u64()))
}

/// Boolean-only SMT check — returns true if valid.
#[wasm_bindgen]
pub fn is_smt_proof_valid(
    state_root_hex: &str,
    account_key_hex: &str,
    proof_bytes: &[u8],
) -> bool {
    verify_smt_proof(state_root_hex, account_key_hex, proof_bytes).is_ok()
}

// ═══════════════════════════════════════════════════════════════
// Chain proof verification (E v2)
// ═══════════════════════════════════════════════════════════════

/// Verify a serialized ChainProofBlob.
/// Returns the chain depth (number of blocks proven) on success.
/// Trustless: cryptographic proof is the authority, not the RPC.
#[wasm_bindgen]
pub fn verify_chain_proof(proof_bytes: &[u8]) -> Result<u32, JsValue> {
    use sahyadri_plonky3::smt_stark::chain_blob::ChainProofBlob;

    let blob = ChainProofBlob::from_bytes(proof_bytes)
        .map_err(|e| JsValue::from_str(&format!("invalid chain proof blob: {e}")))?;

    blob.verify()
        .map_err(|e| JsValue::from_str(&format!("chain proof verify failed: {e}")))?;

    Ok(blob.chain_depth)
}

/// Boolean-only chain proof check.
#[wasm_bindgen]
pub fn is_chain_proof_valid(proof_bytes: &[u8]) -> bool {
    verify_chain_proof(proof_bytes).is_ok()
}

/// Inspect a chain proof without verifying.
/// Returns { chain_depth: number, chain_commitment_hex: string }.
#[wasm_bindgen]
pub fn inspect_chain_proof(proof_bytes: &[u8]) -> Result<JsValue, JsValue> {
    use sahyadri_plonky3::smt_stark::chain_blob::ChainProofBlob;

    let blob = ChainProofBlob::from_bytes(proof_bytes)
        .map_err(|e| JsValue::from_str(&format!("invalid chain proof blob: {e}")))?;

    let result = js_sys::Object::new();
    js_sys::Reflect::set(
        &result,
        &JsValue::from_str("chain_depth"),
        &JsValue::from_f64(blob.chain_depth as f64),
    )
    .map_err(|e| JsValue::from_str(&format!("set depth: {e:?}")))?;

    js_sys::Reflect::set(
        &result,
        &JsValue::from_str("chain_commitment_hex"),
        &JsValue::from_str(&hex::encode(blob.chain_commitment)),
    )
    .map_err(|e| JsValue::from_str(&format!("set commitment: {e:?}")))?;

    Ok(result.into())
}

// ── helpers ────────────────────────────────────────────────────

fn bytes_to_limbs(bytes: &[u8]) -> [Goldilocks; 4] {
    let mut out = [Goldilocks::ZERO; 4];
    for i in 0..4 {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&bytes[i * 8..(i + 1) * 8]);
        out[i] = Goldilocks::from_u64(u64::from_le_bytes(buf));
    }
    out
=======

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
>>>>>>> Stashed changes
}
