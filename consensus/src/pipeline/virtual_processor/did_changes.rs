//! Pure Signatureless Web5 DID state inside the account SMT (`DID_STARK`).
//!
//! Zero public keys and zero Dilithium/asymmetric signatures:
//! - DID format: `did:sahyadri:<csm_address>` where `<csm_address>` is a Bech32m
//!   `Version::SignaturelessStark` address (`csm:s...` / `csmtest:s...`) encoding the
//!   32-byte Poseidon2 address derived from the user's 64-byte (512-bit) secret key `sk`.
//! - Every DID op (`DCRT_STARK`, `DUPD_STARK`, `DDEC_STARK`) is authorized via a Plonky3
//!   `SignaturelessAuthProof` bound to `sender_addr` and the SHA3-256 challenge hash.
//!
//! Leaf key   = hash_key("DID1" || did)
//! Leaf value = content hash of the DidDocument (stored content-addressed)

use crate::model::stores::did_store::DidDocument;
use crate::model::stores::account_store::AccountState;
use crate::model::stores::account_states::AccountStatesStoreReader;
use crate::pipeline::virtual_processor::account_changes::account_key_hash;
use sahyadri_consensus_core::tx::ScriptPublicKey;
use sahyadri_addresses::{Address, Prefix, Version};
use sahyadri_database::prelude::StoreError;
use sahyadri_hashes::Hash;
use sahyadri_smt::{self, H256, NodeStore, SmtError};
use sha3::{Digest, Sha3_256};
use std::collections::HashMap;

pub const MAX_DID_DOC_BYTES: usize = 16 * 1024;
pub const MAX_STARK_DID_PROOF_BYTES: usize = 4 * 1024 * 1024 + 64;
const DID_PREFIX: &str = "did:sahyadri:";

#[derive(Debug)]
pub enum DidError {
    Smt(SmtError),
    Store(StoreError),
    MissingState(String),
}
impl From<SmtError> for DidError {
    fn from(e: SmtError) -> Self {
        DidError::Smt(e)
    }
}
impl From<StoreError> for DidError {
    fn from(e: StoreError) -> Self {
        DidError::Store(e)
    }
}

/// Content-addressed DID state reader (hash -> document). Ok(None) = not stored.
pub trait DidStatesReader {
    fn get_did_state(&self, hash: Hash) -> Result<Option<DidDocument>, StoreError>;
}

pub fn did_key_hash(did: &str) -> H256 {
    let mut bytes = b"DID1".to_vec();
    bytes.extend_from_slice(did.as_bytes());
    sahyadri_smt::hash_key(&bytes)
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u32).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

pub fn did_content_hash(d: &DidDocument) -> Hash {
    let mut out = Vec::with_capacity(256 + d.document.len());
    put_str(&mut out, &d.did);
    put_str(&mut out, &d.csm_address);
    put_str(&mut out, &d.public_key);
    put_str(&mut out, &d.document);
    out.push(d.active as u8);
    out.extend_from_slice(&d.version.to_le_bytes());
    out.extend_from_slice(&d.created_at.to_le_bytes());
    out.extend_from_slice(&d.updated_at.to_le_bytes());
    let mut purposes = d.purposes.clone();
    purposes.sort();
    out.extend_from_slice(&(purposes.len() as u32).to_le_bytes());
    for p in &purposes {
        put_str(&mut out, p);
    }
    let mut services = d.services.clone();
    services.sort();
    out.extend_from_slice(&(services.len() as u32).to_le_bytes());
    for s in &services {
        put_str(&mut out, s);
    }
    let mut h = Sha3_256::new();
    h.update(b"SAHYADRI_DID_STATE_V1");
    h.update(&out);
    Hash::from_slice(&h.finalize())
}

/// Deterministic 32-byte challenge hash for signatureless STARK DID operations.
pub fn did_stark_challenge_hash(op_tag: &str, did: &str, csm_address: &str, document: &str, version: u64, timestamp: u64) -> [u8; 32] {
    let mut out = Vec::with_capacity(256 + document.len());
    put_str(&mut out, op_tag);
    put_str(&mut out, did);
    put_str(&mut out, csm_address);
    put_str(&mut out, document);
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(&timestamp.to_le_bytes());

    let mut h = Sha3_256::new();
    h.update(b"SAHYADRI_DID_STARK_CHALLENGE_V1");
    h.update(&out);
    h.finalize().into()
}

/// Decode a `Version::SignaturelessStark` (`csm:s...`) address for the given network prefix
/// and return its underlying 32-byte Poseidon2 account address.
pub fn parse_signatureless_csm_address(csm_address: &str, expected_prefix: Prefix) -> Option<[u8; 32]> {
    let addr = Address::try_from(csm_address).ok()?;
    if addr.prefix != expected_prefix || addr.version != Version::SignaturelessStark {
        return None;
    }
    addr.payload.as_slice().try_into().ok()
}

// ── Wire format for signatureless DID operations ──

#[derive(Debug, Clone)]
pub enum DidOp {
    Create { did: String, csm_address: String, document: String, timestamp: u64, auth_proof: Vec<u8> },
    Update { did: String, document: String, timestamp: u64, auth_proof: Vec<u8> },
    Deactivate { did: String, timestamp: u64, auth_proof: Vec<u8> },
}

fn rd_bytes<'a>(p: &'a [u8], o: &mut usize, n: usize) -> Option<&'a [u8]> {
    let end = o.checked_add(n)?;
    let b = p.get(*o..end)?;
    *o = end;
    Some(b)
}
fn rd_u32(p: &[u8], o: &mut usize) -> Option<usize> {
    Some(u32::from_le_bytes(rd_bytes(p, o, 4)?.try_into().ok()?) as usize)
}
fn rd_str(p: &[u8], o: &mut usize) -> Option<String> {
    let n = rd_u32(p, o)?;
    String::from_utf8(rd_bytes(p, o, n)?.to_vec()).ok()
}
fn rd_proof(p: &[u8], o: &mut usize) -> Option<Vec<u8>> {
    let n = rd_u32(p, o)?;
    if n == 0 || n > MAX_STARK_DID_PROOF_BYTES {
        return None;
    }
    Some(rd_bytes(p, o, n)?.to_vec())
}

/// Parse pure signatureless DID operations (`DCRT_STARK`, `DUPD_STARK`, `DDEC_STARK`).
/// Legacy Dilithium `DCRT`/`DUPD`/`DDEC` payloads are ignored/deactivated.
pub fn parse_did_op(payload: &[u8], _legacy_sig_size: usize) -> Option<DidOp> {
    if payload.len() < 10 {
        return None;
    }
    match &payload[..10] {
        b"DCRT_STARK" => {
            let mut o = 10usize;
            let did = rd_str(payload, &mut o)?;
            let csm_address = rd_str(payload, &mut o)?;
            let document = rd_str(payload, &mut o)?;
            let timestamp = u64::from_le_bytes(rd_bytes(payload, &mut o, 8)?.try_into().ok()?);
            let auth_proof = rd_proof(payload, &mut o)?;
            if o != payload.len() {
                return None;
            }
            Some(DidOp::Create { did, csm_address, document, timestamp, auth_proof })
        }
        b"DUPD_STARK" => {
            let mut o = 10usize;
            let did = rd_str(payload, &mut o)?;
            let document = rd_str(payload, &mut o)?;
            let timestamp = u64::from_le_bytes(rd_bytes(payload, &mut o, 8)?.try_into().ok()?);
            let auth_proof = rd_proof(payload, &mut o)?;
            if o != payload.len() {
                return None;
            }
            Some(DidOp::Update { did, document, timestamp, auth_proof })
        }
        b"DDEC_STARK" => {
            let mut o = 10usize;
            let did = rd_str(payload, &mut o)?;
            let timestamp = u64::from_le_bytes(rd_bytes(payload, &mut o, 8)?.try_into().ok()?);
            let auth_proof = rd_proof(payload, &mut o)?;
            if o != payload.len() {
                return None;
            }
            Some(DidOp::Deactivate { did, timestamp, auth_proof })
        }
        _ => None,
    }
}

pub fn serialize_did_op(op: &DidOp) -> Vec<u8> {
    let mut out = Vec::new();
    match op {
        DidOp::Create { did, csm_address, document, timestamp, auth_proof } => {
            out.extend_from_slice(b"DCRT_STARK");
            put_str(&mut out, did);
            put_str(&mut out, csm_address);
            put_str(&mut out, document);
            out.extend_from_slice(&timestamp.to_le_bytes());
            out.extend_from_slice(&(auth_proof.len() as u32).to_le_bytes());
            out.extend_from_slice(auth_proof);
        }
        DidOp::Update { did, document, timestamp, auth_proof } => {
            out.extend_from_slice(b"DUPD_STARK");
            put_str(&mut out, did);
            put_str(&mut out, document);
            out.extend_from_slice(&timestamp.to_le_bytes());
            out.extend_from_slice(&(auth_proof.len() as u32).to_le_bytes());
            out.extend_from_slice(auth_proof);
        }
        DidOp::Deactivate { did, timestamp, auth_proof } => {
            out.extend_from_slice(b"DDEC_STARK");
            put_str(&mut out, did);
            out.extend_from_slice(&timestamp.to_le_bytes());
            out.extend_from_slice(&(auth_proof.len() as u32).to_le_bytes());
            out.extend_from_slice(auth_proof);
        }
    }
    out
}

pub fn saras_did_net_id(prefix: Prefix) -> u32 {
    use saras::hash_suite::{HashSuite, Shake256Suite};
    let mut out = [0u8; 4];
    Shake256Suite.xof(b"SARAS_NET_ID", &[prefix.to_string().as_bytes()], &mut out);
    u32::from_le_bytes(out)
}

fn encode_comm_hex(comm: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for &b in comm {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn decode_comm_hex(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let val = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = (val(b[2 * i])? << 4) | val(b[2 * i + 1])?;
    }
    Some(out)
}

fn encode_did_epoch_state(state: &saras::epoch::AccountEpochState) -> String {
    match &state.epoch_root {
        Some(root) => format!("e{}:{:016x}:{}", state.epoch, state.used_bitmap, encode_comm_hex(root)),
        None => format!("e{}:{:016x}", state.epoch, state.used_bitmap),
    }
}

fn decode_did_epoch_state(s: &str) -> Option<saras::epoch::AccountEpochState> {
    let rest = s.strip_prefix('e')?;
    let mut parts = rest.split(':');

    let epoch = parts.next()?.parse::<u64>().ok()?;
    let used_bitmap = u64::from_str_radix(parts.next()?, 16).ok()?;

    let full_mask = saras::params::EPOCH_FULL_MASK;

    if (used_bitmap & !full_mask) != 0 || used_bitmap == full_mask {
        return None;
    }

    let epoch_root = match parts.next() {
        Some(hex_root) => Some(decode_comm_hex(hex_root)?),
        None => None,
    };

    // Reject extra components, including an empty trailing component.
    if parts.next().is_some() {
        return None;
    }

    // Enforce the canonical genesis/post-genesis representation.
    if (epoch == 0 && epoch_root.is_some())
        || (epoch != 0 && epoch_root.is_none())
    {
        return None;
    }

    Some(saras::epoch::AccountEpochState {
        epoch,
        epoch_root,
        used_bitmap,
    })
}

pub fn verify_did_saras_epoch_proof(
    net_id: u32,
    sender_addr: &[u8; 32],
    state: &saras::epoch::AccountEpochState,
    challenge_hash: &[u8; 32],
    proof_bytes: &[u8],
) -> Option<saras::epoch::AccountEpochState> {
    let payload = saras::epoch::SarasEpochPayload::from_bytes(proof_bytes, state.epoch == 0).ok()?;
    saras::epoch::verify_epoch(
        &saras::hash_suite::Shake256Suite,
        net_id,
        saras::params::ActionDomain::DidUpdate,
        sender_addr,
        state,
        challenge_hash,
        &payload,
    )
    .ok()
}

// One consensus ratchet is shared by FLASH and all DID authorization actions.
// The old DID-local encoding is merged only to migrate already-committed DID state.
fn merge_legacy_did_saras_state(account: &mut AccountState, value: &str) -> bool {
    if value.is_empty() {
        return true;
    }
    let Some(legacy) = decode_did_epoch_state(value) else {
        return false;
    };

    if legacy.epoch > account.saras_index {
        account.saras_index = legacy.epoch;
        account.saras_commitment = legacy.epoch_root;
        account.saras_used_bitmap = legacy.used_bitmap;
        return true;
    }
    if legacy.epoch < account.saras_index {
        return true;
    }

    if account.saras_index == 0 {
        if account.saras_commitment.is_some() || legacy.epoch_root.is_some() {
            return false;
        }
    } else if account.saras_commitment != legacy.epoch_root {
        return false;
    }

    let merged_bitmap = account.saras_used_bitmap | legacy.used_bitmap;
    if merged_bitmap == saras::params::EPOCH_FULL_MASK {
        return false;
    }
    account.saras_used_bitmap = merged_bitmap;
    true
}

fn shared_saras_account_state_mut<'a>(
    smt: &mut impl NodeStore,
    root: H256,
    account_states: &dyn AccountStatesStoreReader,
    account_changes: &'a mut Vec<(ScriptPublicKey, AccountState)>,
    sender_addr: &[u8; 32],
) -> Result<&'a mut AccountState, DidError> {
    // This is the exact address-to-account mapping used by FLASH.
    let spk = super::flash_tx::flash_addr_to_spk(sender_addr);
    let index = match account_changes.iter().position(|(key, _)| key == &spk) {
        Some(index) => index,
        None => {
            let key = account_key_hash(&spk);
            let state = match sahyadri_smt::get(smt, root, &key)? {
                Some(state_hash) => account_states.get(Hash::from_bytes(state_hash))?,
                None => AccountState::default(),
            };
            account_changes.push((spk, state));
            account_changes.len() - 1
        }
    };
    Ok(&mut account_changes[index].1)
}

fn consume_shared_saras_did_authorization(
    smt: &mut impl NodeStore,
    root: H256,
    account_states: &dyn AccountStatesStoreReader,
    account_changes: &mut Vec<(ScriptPublicKey, AccountState)>,
    sender_addr: &[u8; 32],
    net_id: u32,
    challenge: &[u8; 32],
    proof: &[u8],
    legacy_did_state: Option<&str>,
) -> Result<Option<saras::epoch::AccountEpochState>, DidError> {
    let account = shared_saras_account_state_mut(
        smt, root, account_states, account_changes, sender_addr,
    )?;
    let original = account.clone();

    if let Some(legacy) = legacy_did_state {
        if !merge_legacy_did_saras_state(account, legacy) {
            *account = original;
            return Ok(None);
        }
    }

    let current = saras::epoch::AccountEpochState {
        epoch: account.saras_index,
        epoch_root: account.saras_commitment,
        used_bitmap: account.saras_used_bitmap,
    };
    let Some(next) = verify_did_saras_epoch_proof(
        net_id, sender_addr, &current, challenge, proof,
    ) else {
        *account = original;
        return Ok(None);
    };

    account.saras_index = next.epoch;
    account.saras_commitment = next.epoch_root;
    account.saras_used_bitmap = next.used_bitmap;
    Ok(Some(next))
}

// ── State transition ──

fn lookup(
    smt: &impl NodeStore,
    states: &dyn DidStatesReader,
    root: H256,
    touched: &HashMap<String, DidDocument>,
    did: &str,
) -> Result<Option<DidDocument>, DidError> {
    if let Some(d) = touched.get(did) {
        return Ok(Some(d.clone()));
    }
    match sahyadri_smt::get(smt, root, &did_key_hash(did))? {
        None => Ok(None),
        Some(h) => match states.get_did_state(Hash::from_bytes(h))? {
            Some(d) => Ok(Some(d)),
            None => Err(DidError::MissingState(did.to_string())),
        },
    }
}

/// Apply a block's signatureless DID ops on top of `root`. Invalid ops are skipped.
pub fn compute_block_did_changes(
    root: H256,
    smt: &mut impl NodeStore,
    states: &dyn DidStatesReader,
    account_states: &dyn AccountStatesStoreReader,
    account_changes: &mut Vec<(ScriptPublicKey, AccountState)>,
    ops: &[DidOp],
    daa_score: u64,
    prefix: Prefix,
    _legacy_verify: &dyn Fn(&[u8], &[u8], &[u8]) -> bool,
) -> Result<(H256, Vec<DidDocument>), DidError> {
    const MAX_DID_OPS_PER_BLOCK: usize = 100;
    let ops: &[DidOp] = if ops.len() > MAX_DID_OPS_PER_BLOCK { &ops[..MAX_DID_OPS_PER_BLOCK] } else { ops };

    let net_id = saras_did_net_id(prefix);
    let mut touched: HashMap<String, DidDocument> = HashMap::new();

    for op in ops {
        match op {
            DidOp::Create { did, csm_address, document, timestamp, auth_proof } => {
                if document.len() > MAX_DID_DOC_BYTES || *did != format!("{}{}", DID_PREFIX, csm_address) {
                    continue;
                }
                let Some(sender_addr) = parse_signatureless_csm_address(csm_address, prefix) else {
                    log::debug!("SAHYADRI DID_STARK: invalid signatureless address {}", csm_address);
                    continue;
                };
                if lookup(&*smt, states, root, &touched, did)?.is_some() {
                    continue;
                }
                let challenge = did_stark_challenge_hash("did:create", did, csm_address, document, 1, *timestamp);
                let Some(next_state) = consume_shared_saras_did_authorization(
                    smt, root, account_states, account_changes, &sender_addr,
                    net_id, &challenge, auth_proof, None,
                )? else {
                    log::debug!("SAHYADRI DID: SARAS authorization failed or slot already consumed on create for {}", did);
                    continue;
                };
                touched.insert(
                    did.clone(),
                    DidDocument {
                        did: did.clone(),
                        csm_address: csm_address.clone(),
                        public_key: encode_did_epoch_state(&next_state),
                        document: document.clone(),
                        purposes: vec!["authentication".to_string(), "sarasRatchetAuth".to_string()],
                        services: vec![],
                        active: true,
                        created_at: daa_score,
                        updated_at: daa_score,
                        version: 1,
                    },
                );
            }
            DidOp::Update { did, document, timestamp, auth_proof } => {
                if document.len() > MAX_DID_DOC_BYTES {
                    continue;
                }
                let Some(mut cur) = lookup(&*smt, states, root, &touched, did)? else { continue };
                if !cur.active {
                    continue;
                }
                let Some(sender_addr) = parse_signatureless_csm_address(&cur.csm_address, prefix) else {
                    continue;
                };
                let Some(new_version) = cur.version.checked_add(1) else {
                    continue;
                };
                let challenge = did_stark_challenge_hash("did:update", &cur.did, &cur.csm_address, document, new_version, *timestamp);
                let Some(next_state) = consume_shared_saras_did_authorization(
                    smt, root, account_states, account_changes, &sender_addr,
                    net_id, &challenge, auth_proof, Some(&cur.public_key),
                )? else {
                    log::debug!("SAHYADRI DID: SARAS authorization failed or slot already consumed on update for {}", did);
                    continue;
                };
                cur.public_key = encode_did_epoch_state(&next_state);
                cur.document = document.clone();
                cur.updated_at = daa_score;
                cur.version = new_version;
                touched.insert(did.clone(), cur);
            }
            DidOp::Deactivate { did, timestamp, auth_proof } => {
                let Some(mut cur) = lookup(&*smt, states, root, &touched, did)? else { continue };
                if !cur.active {
                    continue;
                }
                let Some(sender_addr) = parse_signatureless_csm_address(&cur.csm_address, prefix) else {
                    continue;
                };
                let Some(new_version) = cur.version.checked_add(1) else {
                    continue;
                };
                let challenge = did_stark_challenge_hash("did:deactivate", &cur.did, &cur.csm_address, "", new_version, *timestamp);
                let Some(next_state) = consume_shared_saras_did_authorization(
                    smt, root, account_states, account_changes, &sender_addr,
                    net_id, &challenge, auth_proof, Some(&cur.public_key),
                )? else {
                    log::debug!("SAHYADRI DID: SARAS authorization failed or slot already consumed on deactivate for {}", did);
                    continue;
                };
                cur.public_key = encode_did_epoch_state(&next_state);
                cur.active = false;
                cur.updated_at = daa_score;
                cur.version = new_version;
                touched.insert(did.clone(), cur);
            }
        }
    }

    let mut new_root = root;
    // Commit the updated shared AccountState ratchets into the same SMT.
    for (spk, state) in account_changes.iter() {
        let key = account_key_hash(spk);
        let leaf = if state.is_empty() {
            None
        } else {
            Some(state.content_hash().as_bytes())
        };
        new_root = sahyadri_smt::update(smt, new_root, &key, leaf)?;
    }
    let mut changed = Vec::with_capacity(touched.len());
    for (did, doc) in touched {
        let leaf = did_content_hash(&doc).as_bytes();
        new_root = sahyadri_smt::update(smt, new_root, &did_key_hash(&did), Some(leaf))?;
        changed.push(doc);
    }
    Ok((new_root, changed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct MemAccountStates(HashMap<Hash, AccountState>);

    impl AccountStatesStoreReader for MemAccountStates {
        fn get(&self, state_hash: Hash) -> Result<AccountState, StoreError> {
            self.0.get(&state_hash).cloned().ok_or_else(|| {
                StoreError::DataInconsistency(format!("state not found: {state_hash}"))
            })
        }
    }

    #[test]
    fn did_epoch_state_decoder_rejects_noncanonical_values() {
        let genesis = saras::epoch::AccountEpochState::genesis();
        let encoded_genesis = encode_did_epoch_state(&genesis);
        assert!(decode_did_epoch_state(&encoded_genesis).is_some());

        let epoch_one = saras::epoch::AccountEpochState {
            epoch: 1,
            epoch_root: Some([0u8; 32]),
            used_bitmap: 0,
        };
        let encoded_epoch_one = encode_did_epoch_state(&epoch_one);
        assert!(decode_did_epoch_state(&encoded_epoch_one).is_some());

        let epoch_zero_with_root = saras::epoch::AccountEpochState {
            epoch: 0,
            epoch_root: Some([0u8; 32]),
            used_bitmap: 0,
        };
        assert!(decode_did_epoch_state(
            &encode_did_epoch_state(&epoch_zero_with_root)
        ).is_none());

        let epoch_one_without_root = saras::epoch::AccountEpochState {
            epoch: 1,
            epoch_root: None,
            used_bitmap: 0,
        };
        assert!(decode_did_epoch_state(
            &encode_did_epoch_state(&epoch_one_without_root)
        ).is_none());

        let mut high_bitmap = saras::epoch::AccountEpochState::genesis();
        high_bitmap.used_bitmap = saras::params::EPOCH_FULL_MASK + 1;
        assert!(decode_did_epoch_state(
            &encode_did_epoch_state(&high_bitmap)
        ).is_none());

        let mut full_bitmap = saras::epoch::AccountEpochState::genesis();
        full_bitmap.used_bitmap = saras::params::EPOCH_FULL_MASK;
        assert!(decode_did_epoch_state(
            &encode_did_epoch_state(&full_bitmap)
        ).is_none());

        let trailing = format!("{}:unexpected", encoded_genesis);
        assert!(decode_did_epoch_state(&trailing).is_none());
    }
    use sahyadri_smt::MemStore as SmtMem;

    struct MemDidStates(HashMap<Hash, DidDocument>);
    impl DidStatesReader for MemDidStates {
        fn get_did_state(&self, hash: Hash) -> Result<Option<DidDocument>, StoreError> {
            Ok(self.0.get(&hash).cloned())
        }
    }

    #[test]
    fn test_saras_did_create_update_reject_and_deactivate() {
        let account_states = MemAccountStates::default();
        let mut account_changes: Vec<(ScriptPublicKey, AccountState)> = Vec::new();
        let hasher = saras::hash_suite::Shake256Suite;
        let sk = saras::MasterSecret([0x41u8; 32]);
        let id = saras::epoch::keygen_epoch(&hasher, &sk);
        let prefix = Prefix::Mainnet;
        let net_id = saras_did_net_id(prefix);

        let csm_address = Address::new(prefix, Version::SignaturelessStark, &id.address).to_string();
        let did = format!("{}{}", DID_PREFIX, csm_address);

        let mut smt = SmtMem::default();
        let mut states = MemDidStates(HashMap::new());
        let noop_legacy = |_: &[u8], _: &[u8], _: &[u8]| false;

        let doc1 = r#"{"service":"https://sahyadri.io"}"#;
        let ch1 = did_stark_challenge_hash("did:create", &did, &csm_address, doc1, 1, 100);
        let (p1, _) = saras::epoch::authorize_epoch(&hasher, &id, &sk, net_id, saras::params::ActionDomain::DidUpdate, 0, 0, false, &ch1, 50_000).unwrap();
        let op1 = DidOp::Create {
            did: did.clone(),
            csm_address: csm_address.clone(),
            document: doc1.to_string(),
            timestamp: 100,
            auth_proof: p1.to_bytes(),
        };

        let (root1, changed1) = compute_block_did_changes(sahyadri_smt::EMPTY, &mut smt, &states, &account_states, &mut account_changes, &[op1], 10, prefix, &noop_legacy).unwrap();
        assert_eq!(changed1.len(), 1);
        assert_eq!(changed1[0].version, 1);
        assert!(changed1[0].active);
        for d in changed1 {
            states.0.insert(did_content_hash(&d), d);
        }

        let doc2 = r#"{"service":"https://wallet.sahyadri.io"}"#;
        let ch2 = did_stark_challenge_hash("did:update", &did, &csm_address, doc2, 2, 200);
        let (p2, _) = saras::epoch::authorize_epoch(&hasher, &id, &sk, net_id, saras::params::ActionDomain::DidUpdate, 0, 5, false, &ch2, 50_000).unwrap();
        let op2 = DidOp::Update {
            did: did.clone(),
            document: doc2.to_string(),
            timestamp: 200,
            auth_proof: p2.to_bytes(),
        };

        let (root2, changed2) = compute_block_did_changes(root1, &mut smt, &states, &account_states, &mut account_changes, &[op2], 20, prefix, &noop_legacy).unwrap();
        assert_eq!(changed2.len(), 1);
        assert_eq!(changed2[0].version, 2);
        assert_eq!(changed2[0].document, doc2);
        for d in changed2 {
            states.0.insert(did_content_hash(&d), d);
        }

        let bad_sk = saras::MasterSecret([0x99u8; 32]);
        let bad_id = saras::epoch::keygen_epoch(&hasher, &bad_sk);
        let ch3 = did_stark_challenge_hash("did:deactivate", &did, &csm_address, "", 3, 300);
        let (bad_p, _) = saras::epoch::authorize_epoch(&hasher, &bad_id, &bad_sk, net_id, saras::params::ActionDomain::DidUpdate, 0, 2, false, &ch3, 50_000).unwrap();
        let bad_op = DidOp::Deactivate { did: did.clone(), timestamp: 300, auth_proof: bad_p.to_bytes() };
        let (root_bad, changed_bad) = compute_block_did_changes(root2, &mut smt, &states, &account_states, &mut account_changes, &[bad_op], 30, prefix, &noop_legacy).unwrap();
        assert_eq!(root_bad, root2);
        assert!(changed_bad.is_empty());

        let (p3, _) = saras::epoch::authorize_epoch(&hasher, &id, &sk, net_id, saras::params::ActionDomain::DidUpdate, 0, 2, true, &ch3, 50_000).unwrap();
        let op3 = DidOp::Deactivate { did: did.clone(), timestamp: 300, auth_proof: p3.to_bytes() };
        let (_root3, changed3) = compute_block_did_changes(root2, &mut smt, &states, &account_states, &mut account_changes, &[op3], 31, prefix, &noop_legacy).unwrap();
        assert_eq!(changed3.len(), 1);
        assert!(!changed3[0].active);
        assert_eq!(changed3[0].version, 3);
    }
    #[test]
    fn did_create_rejects_a_payment_consumed_saras_slot() {
        let hasher = saras::hash_suite::Shake256Suite;
        let secret = saras::MasterSecret([0x71u8; 32]);
        let identity = saras::epoch::keygen_epoch(&hasher, &secret);
        let prefix = Prefix::Mainnet;
        let net_id = saras_did_net_id(prefix);
        let slot = 6u8;

        let payment_body = b"FLASH payment consumed this SARAS slot";
        let (payment_payload, _) = saras::epoch::authorize_epoch(
            &hasher, &identity, &secret, net_id,
            saras::params::ActionDomain::PaymentTx,
            0, slot, false, payment_body, 50_000,
        ).unwrap();
        let after_payment = saras::epoch::verify_epoch(
            &hasher, net_id, saras::params::ActionDomain::PaymentTx,
            &identity.address, &saras::epoch::AccountEpochState::genesis(),
            payment_body, &payment_payload,
        ).unwrap();

        let csm_address =
            Address::new(prefix, Version::SignaturelessStark, &identity.address).to_string();
        let did = format!("{}{}", DID_PREFIX, csm_address);
        let document = r#"{"service":"https://sahyadri.io"}"#.to_string();
        let challenge =
            did_stark_challenge_hash("did:create", &did, &csm_address, &document, 1, 100);
        let (did_payload, _) = saras::epoch::authorize_epoch(
            &hasher, &identity, &secret, net_id,
            saras::params::ActionDomain::DidUpdate,
            0, slot, false, &challenge, 50_000,
        ).unwrap();

        let sender_spk = super::super::flash_tx::flash_addr_to_spk(&identity.address);
        let payment_state = AccountState {
            saras_index: after_payment.epoch,
            saras_commitment: after_payment.epoch_root,
            saras_used_bitmap: after_payment.used_bitmap,
            ..AccountState::default()
        };
        let state_hash = payment_state.content_hash();
        let mut account_states = MemAccountStates::default();
        account_states.0.insert(state_hash, payment_state);
        let account_value: [u8; 32] = state_hash.as_bytes().try_into().unwrap();
        let account_key = account_key_hash(&sender_spk);
        let mut smt = SmtMem::default();
        let parent_root = sahyadri_smt::update(
            &mut smt, sahyadri_smt::EMPTY, &account_key, Some(account_value),
        ).unwrap();

        let states = MemDidStates(HashMap::new());
        let mut account_changes = Vec::new();
        let op = DidOp::Create {
            did, csm_address, document, timestamp: 100,
            auth_proof: did_payload.to_bytes(),
        };
        let (root_after, changed) = compute_block_did_changes(
            parent_root, &mut smt, &states, &account_states, &mut account_changes,
            &[op], 10, prefix, &|_, _, _| false,
        ).unwrap();

        assert!(changed.is_empty(), "DID must not reuse the PaymentTx WOTS slot");
        assert_eq!(root_after, parent_root, "rejected DID auth must not change the SMT root");
        assert_eq!(account_changes.len(), 1);
        assert_eq!(account_changes[0].1.saras_used_bitmap, 1u64 << slot);
    }

}
