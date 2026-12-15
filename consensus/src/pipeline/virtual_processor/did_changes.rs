//! DID state inside the account SMT.
//! PHASE A: pure logic only. NOT called from consensus yet.
//!
//! Leaf key   = hash_key("DID1" || did)
//! Leaf value = content hash of the DidDocument (stored content-addressed)
//! No wall-clock: created_at / updated_at carry the block DAA score.

use crate::model::stores::did_store::DidDocument;
use sahyadri_addresses::Prefix;
use sahyadri_database::prelude::StoreError;
use sahyadri_hashes::Hash;
<<<<<<< Updated upstream
use sahyadri_smt::{NodeStore, SmtError, H256};
=======
use sahyadri_smt::{self, H256, NodeStore, SmtError};
>>>>>>> Stashed changes
use sha3::{Digest, Sha3_256};
use std::collections::HashMap;

pub const MAX_DID_DOC_BYTES: usize = 16 * 1024;
const DID_PREFIX: &str = "did:sahyadri:";
const PUBKEY_BYTES: usize = 1952;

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

/// Binding hash — used ONLY for DCRT/DUPD signature binding.
/// Excludes created_at/updated_at (which carry DAA score and are not
/// known to the wallet at signing time). Binding covers:
///   did + csm_address + public_key + document + version
pub fn did_binding_hash(
    did: &str,
    csm_address: &str,
    public_key_hex: &str,
    document: &str,
    version: u64,
) -> Hash {
    let mut out = Vec::with_capacity(256 + document.len());
    put_str(&mut out, did);
    put_str(&mut out, csm_address);
    put_str(&mut out, public_key_hex);
    put_str(&mut out, document);
    out.extend_from_slice(&version.to_le_bytes());

    let mut h = Sha3_256::new();
    h.update(b"SAHYADRI_DID_BIND_V1");
    h.update(&out);
    Hash::from_slice(&h.finalize())
}

/// Derive CSM address from Dilithium pubkey with network-aware prefix.
/// MUST match SDK's `pubkeyToAddress` in `sahyadri-sdk/src/address.ts`.
fn derive_csm_address(pubkey: &[u8], prefix: Prefix) -> String {
    use sha3::{Digest, Sha3_256};
    use sahyadri_addresses::{Address, Version};

    let hash = Sha3_256::digest(pubkey);
    let hash20 = &hash[..20];
    Address::new(prefix, Version::PubKeyDilithium, hash20).to_string()
}

// ── Payload parsing (same wire format as the current commit handlers) ──

#[derive(Debug, Clone)]
pub enum DidOp {
    Create { pubkey: Vec<u8>, did: String, csm_address: String, document: String, timestamp: u64, sig: Vec<u8> },
    Update { did: String, document: String, timestamp: u64, sig: Vec<u8> },
    Deactivate { did: String, timestamp: u64, sig: Vec<u8> },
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

/// `sig_size` = SIG_SIZE of the Dilithium mode used by the node.
pub fn parse_did_op(payload: &[u8], sig_size: usize) -> Option<DidOp> {
    if payload.len() < 4 + sig_size {
        return None;
    }
    let (body, sig) = payload.split_at(payload.len() - sig_size);
    let sig = sig.to_vec();
    let mut o = 4usize;
    match &body[..4] {
        b"DCRT" => {
            let did = rd_str(body, &mut o)?;
            let pubkey = rd_bytes(body, &mut o, PUBKEY_BYTES)?.to_vec();
            let csm_address = rd_str(body, &mut o)?;
            let document = rd_str(body, &mut o)?;
            let timestamp = u64::from_le_bytes(rd_bytes(body, &mut o, 8)?.try_into().ok()?);
            if o != body.len() {
                return None;
            }
            Some(DidOp::Create { pubkey, did, csm_address, document, timestamp, sig })
        }
        b"DUPD" => {
            let did = rd_str(body, &mut o)?;
            let document = rd_str(body, &mut o)?;
            let timestamp = u64::from_le_bytes(rd_bytes(body, &mut o, 8)?.try_into().ok()?);
            if o != body.len() {
                return None;
            }
            Some(DidOp::Update { did, document, timestamp, sig })
        }
        b"DDEC" => {
            let did = rd_str(body, &mut o)?;
            let timestamp = u64::from_le_bytes(rd_bytes(body, &mut o, 8)?.try_into().ok()?);
            if o != body.len() {
                return None;
            }
            Some(DidOp::Deactivate { did, timestamp, sig })
        }
        _ => None,
    }
}

<<<<<<< Updated upstream
=======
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

pub fn salher_did_net_id(prefix: Prefix) -> u32 {
    use salher::hash_suite::{HashSuite, Shake256Suite};
    let mut out = [0u8; 4];
    Shake256Suite.xof(b"SALHER_NET_ID", &[prefix.to_string().as_bytes()], &mut out);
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

fn encode_did_epoch_state(state: &salher::epoch::AccountEpochState) -> String {
    match &state.epoch_root {
        Some(root) => format!("e{}:{:016x}:{}", state.epoch, state.used_bitmap, encode_comm_hex(root)),
        None => format!("e{}:{:016x}", state.epoch, state.used_bitmap),
    }
}

fn decode_did_epoch_state(s: &str) -> Option<salher::epoch::AccountEpochState> {
    let rest = s.strip_prefix('e')?;
    let mut parts = rest.split(':');
    let epoch = parts.next()?.parse::<u64>().ok()?;
    let used_bitmap = u64::from_str_radix(parts.next()?, 16).ok()?;
    let epoch_root = match parts.next() {
        Some(hex_root) => Some(decode_comm_hex(hex_root)?),
        None => None,
    };
    Some(salher::epoch::AccountEpochState { epoch, epoch_root, used_bitmap })
}

pub fn verify_did_salher_epoch_proof(
    net_id: u32,
    sender_addr: &[u8; 32],
    state: &salher::epoch::AccountEpochState,
    challenge_hash: &[u8; 32],
    proof_bytes: &[u8],
) -> Option<salher::epoch::AccountEpochState> {
    let payload = salher::epoch::SalherEpochPayload::from_bytes(proof_bytes, state.epoch == 0).ok()?;
    salher::epoch::verify_epoch(
        &salher::hash_suite::Shake256Suite,
        net_id,
        salher::params::ActionDomain::DidUpdate,
        sender_addr,
        state,
        challenge_hash,
        &payload,
    )
    .ok()
}

>>>>>>> Stashed changes
// ── State transition ──

fn hex_to_bytes(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = vec![0u8; s.len() / 2];
    faster_hex::hex_decode(s.as_bytes(), &mut out).ok()?;
    Some(out)
}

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

/// Apply a block's DID ops on top of `root`. Invalid ops are skipped (never fail the block).
/// `verify(pubkey, sig, msg)` is injected so this file needs no Dilithium imports.
pub fn compute_block_did_changes(
    root: H256,
    smt: &mut impl NodeStore,
    states: &dyn DidStatesReader,
    ops: &[DidOp],
    daa_score: u64,
    prefix: Prefix,
    verify: &dyn Fn(&[u8], &[u8], &[u8]) -> bool,
) -> Result<(H256, Vec<DidDocument>), DidError> {
    // Cap per-block DID operations to prevent block-space exhaustion.
    // Both commit and verify paths apply the same truncation, so state
    // remains consistent across nodes.
    const MAX_DID_OPS_PER_BLOCK: usize = 100;
    let ops: &[DidOp] = if ops.len() > MAX_DID_OPS_PER_BLOCK {
        &ops[..MAX_DID_OPS_PER_BLOCK]
    } else {
        ops
    };

    let net_id = salher_did_net_id(prefix);
    let mut touched: HashMap<String, DidDocument> = HashMap::new();

    for op in ops {
        match op {
            DidOp::Create { pubkey, did, csm_address, document, timestamp: _timestamp, sig } => {
                if document.len() > MAX_DID_DOC_BYTES || *did != format!("{}{}", DID_PREFIX, csm_address) {
                    continue;
                }

                // Squatting check — csm_address must derive from pubkey
                let derived = derive_csm_address(pubkey, prefix);
                if derived != *csm_address {
                    log::debug!(
                        "SAHYADRI DID: csm_address mismatch — expected {}, got {}",
                        derived, csm_address
                    );
                    continue;
                }

                if lookup(&*smt, states, root, &touched, did)?.is_some() {
                    continue;
                }
<<<<<<< Updated upstream
                let pubkey_hex = faster_hex::hex_string(pubkey);
                let binding = did_binding_hash(did, csm_address, &pubkey_hex, document, 1);
                let binding_hex = faster_hex::hex_string(&binding.as_bytes());
                let msg = format!("did:create:{}:1:{}", csm_address, binding_hex);
                if !verify(pubkey, sig, msg.as_bytes()) {
=======
                let challenge = did_stark_challenge_hash("did:create", did, csm_address, document, 1, *timestamp);
                let genesis_state = salher::epoch::AccountEpochState::genesis();
                let Some(next_state) = verify_did_salher_epoch_proof(net_id, &sender_addr, &genesis_state, &challenge, auth_proof) else {
                    log::debug!("SAHYADRI DID: SALHER epoch auth failed on create for {}", did);
>>>>>>> Stashed changes
                    continue;
                };
                touched.insert(
                    did.clone(),
                    DidDocument {
                        did: did.clone(),
                        csm_address: csm_address.clone(),
<<<<<<< Updated upstream
                        public_key: faster_hex::hex_string(pubkey),
                        document: document.clone(),
                        purposes: vec!["authentication".to_string()],
=======
                        public_key: encode_did_epoch_state(&next_state),
                        document: document.clone(),
                        purposes: vec!["authentication".to_string(), "salherRatchetAuth".to_string()],
>>>>>>> Stashed changes
                        services: vec![],
                        active: true,
                        created_at: daa_score,
                        updated_at: daa_score,
                        version: 1,
                    },
                );
            }
            DidOp::Update { did, document, timestamp: _timestamp, sig } => {
                if document.len() > MAX_DID_DOC_BYTES {
                    continue;
                }
                let Some(mut cur) = lookup(&*smt, states, root, &touched, did)? else { continue };
                if !cur.active {
                    continue;
                }
                let Some(pk) = hex_to_bytes(&cur.public_key) else { continue };
                let Some(new_version) = cur.version.checked_add(1) else {
                    log::debug!("SAHYADRI DID: version overflow on update, skipping");
                    continue;
                };
<<<<<<< Updated upstream
                let binding = did_binding_hash(
                    &cur.did,
                    &cur.csm_address,
                    &cur.public_key,
                    document,
                    new_version,
                );
                let binding_hex = faster_hex::hex_string(&binding.as_bytes());
                let msg = format!("did:update:{}:{}:{}", cur.csm_address, new_version, binding_hex);
                if !verify(&pk, sig, msg.as_bytes()) {
=======
                let Some(cur_state) = decode_did_epoch_state(&cur.public_key) else {
>>>>>>> Stashed changes
                    continue;
                };
                let challenge = did_stark_challenge_hash("did:update", &cur.did, &cur.csm_address, document, new_version, *timestamp);
                let Some(next_state) = verify_did_salher_epoch_proof(net_id, &sender_addr, &cur_state, &challenge, auth_proof) else {
                    log::debug!("SAHYADRI DID: SALHER epoch auth failed on update for {}", did);
                    continue;
                };
                cur.public_key = encode_did_epoch_state(&next_state);
                cur.document = document.clone();
                cur.updated_at = daa_score;
                cur.version = new_version;
                touched.insert(did.clone(), cur);
            }
            DidOp::Deactivate { did, timestamp: _timestamp, sig } => {
                let Some(mut cur) = lookup(&*smt, states, root, &touched, did)? else { continue };
                if !cur.active {
                    continue;
                }
                let Some(pk) = hex_to_bytes(&cur.public_key) else { continue };
                let Some(new_version) = cur.version.checked_add(1) else {
                    log::debug!("SAHYADRI DID: version overflow on deactivate, skipping");
                    continue;
                };
<<<<<<< Updated upstream
                let msg = format!("did:deactivate:{}:{}", cur.csm_address, new_version);
                if !verify(&pk, sig, msg.as_bytes()) {
=======
                let Some(cur_state) = decode_did_epoch_state(&cur.public_key) else {
>>>>>>> Stashed changes
                    continue;
                };
                let challenge = did_stark_challenge_hash("did:deactivate", &cur.did, &cur.csm_address, "", new_version, *timestamp);
                let Some(next_state) = verify_did_salher_epoch_proof(net_id, &sender_addr, &cur_state, &challenge, auth_proof) else {
                    log::debug!("SAHYADRI DID: SALHER epoch auth failed on deactivate for {}", did);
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
<<<<<<< Updated upstream
    use sahyadri_smt::{MemStore, EMPTY};
=======
    use sahyadri_smt::MemStore as SmtMem;
>>>>>>> Stashed changes

    struct MemDidStates(HashMap<Hash, DidDocument>);
    impl DidStatesReader for MemDidStates {
        fn get_did_state(&self, hash: Hash) -> Result<Option<DidDocument>, StoreError> {
            Ok(self.0.get(&hash).cloned())
        }
    }

    fn create_op(addr: &str) -> DidOp {
        DidOp::Create {
            pubkey: vec![7; PUBKEY_BYTES],
            did: format!("did:sahyadri:{}", addr),
            csm_address: addr.to_string(),
            document: "{}".to_string(),
            timestamp: 1,
            sig: vec![],
        }
    }

    #[test]
<<<<<<< Updated upstream
    fn duplicate_create_is_skipped() {
        let mut smt = MemStore::default();
        let ok = |_: &[u8], _: &[u8], _: &[u8]| true;
        let addr = derive_csm_address(&vec![7u8; PUBKEY_BYTES], Prefix::Testnet);
        let ops = vec![create_op(&addr), create_op(&addr)];
        let (root, changed) =
            compute_block_did_changes(EMPTY, &mut smt, &MockStates::default(), &ops, 10, Prefix::Testnet, &ok).unwrap();
        assert_eq!(changed.len(), 1);
        assert_ne!(root, EMPTY);
    }

    #[test]
    fn bad_signature_changes_nothing() {
        let mut smt = MemStore::default();
        let bad = |_: &[u8], _: &[u8], _: &[u8]| false;
        let (root, changed) =
            compute_block_did_changes(EMPTY, &mut smt, &MockStates::default(), &[create_op("csm1a")], 10, Prefix::Testnet, &bad)
                .unwrap();
        assert!(changed.is_empty());
        assert_eq!(root, EMPTY);
    }

    #[test]
    fn root_is_order_independent() {
        let ok = |_: &[u8], _: &[u8], _: &[u8]| true;
        let mut s1 = MemStore::default();
        let mut s2 = MemStore::default();
        let (r1, _) = compute_block_did_changes(
                EMPTY, &mut s1, &MockStates::default(), &[create_op("csm1a"), create_op("csm1b")], 5, Prefix::Testnet, &ok,
        )
        .unwrap();
        let (r2, _) = compute_block_did_changes(
                EMPTY, &mut s2, &MockStates::default(), &[create_op("csm1b"), create_op("csm1a")], 5, Prefix::Testnet, &ok,
        )
        .unwrap();
        assert_eq!(r1, r2);
    }
}

#[cfg(test)]
mod strict_parse_tests {
    use super::*;

    fn enc_str(v: &mut Vec<u8>, s: &str) {
        v.extend_from_slice(&(s.len() as u32).to_le_bytes());
        v.extend_from_slice(s.as_bytes());
    }

    #[test]
    fn dupd_roundtrip_and_junk_rejected() {
        let sig = [7u8; 8];
        let mut ok = b"DUPD".to_vec();
        enc_str(&mut ok, "did:csm:abc");
        enc_str(&mut ok, "{\"a\":1}");
        ok.extend_from_slice(&42u64.to_le_bytes());
        ok.extend_from_slice(&sig);
        assert!(matches!(parse_did_op(&ok, 8), Some(DidOp::Update { timestamp: 42, .. })));

        let mut bad = b"DUPD".to_vec();
        enc_str(&mut bad, "did:csm:abc");
        enc_str(&mut bad, "{\"a\":1}");
        bad.push(0xFF); // junk between document and timestamp
        bad.extend_from_slice(&42u64.to_le_bytes());
        bad.extend_from_slice(&sig);
        assert!(parse_did_op(&bad, 8).is_none());
    }
}

#[cfg(test)]
mod golden_wire_tests {
    use super::*;

    // Shared golden vector (the RPC builder test must produce exactly these bytes):
    // "DUPD" | u32le(11) "did:csm:abc" | u32le(7) {"a":1} | u64le(42) | sig = 8 x 0x07
    const DUPD_GOLDEN_HEX: &str = concat!(
        "44555044", "0b000000", "6469643a63736d3a616263",
        "07000000", "7b2261223a317d", "2a00000000000000", "0707070707070707"
    );

    fn enc_str(v: &mut Vec<u8>, s: &str) {
        v.extend_from_slice(&(s.len() as u32).to_le_bytes());
        v.extend_from_slice(s.as_bytes());
    }

    #[test]
    fn dupd_golden_vector_parses() {
        let p = hex_to_bytes(DUPD_GOLDEN_HEX).unwrap();
        match parse_did_op(&p, 8) {
            Some(DidOp::Update { did, document, timestamp, sig }) => {
                assert_eq!(did, "did:csm:abc");
                assert_eq!(document, r#"{"a":1}"#);
                assert_eq!(timestamp, 42);
                assert_eq!(sig, vec![7u8; 8]);
            }
            other => panic!("unexpected parse result: {:?}", other),
        }
    }

    #[test]
    fn ddec_roundtrip_and_junk_rejected() {
        let sig = [7u8; 8];
        let mut ok = b"DDEC".to_vec();
        enc_str(&mut ok, "did:csm:abc");
        ok.extend_from_slice(&42u64.to_le_bytes());
        ok.extend_from_slice(&sig);
        assert!(matches!(parse_did_op(&ok, 8), Some(DidOp::Deactivate { timestamp: 42, .. })));

        let mut bad = b"DDEC".to_vec();
        enc_str(&mut bad, "did:csm:abc");
        bad.push(0xFF);
        bad.extend_from_slice(&42u64.to_le_bytes());
        bad.extend_from_slice(&sig);
        assert!(parse_did_op(&bad, 8).is_none());
    }

    #[test]
    fn dcrt_roundtrip_and_junk_rejected() {
        let sig = [7u8; 8];
        let build = |junk: bool| {
            let mut p = b"DCRT".to_vec();
            enc_str(&mut p, "did:csm:abc");
            p.extend_from_slice(&vec![9u8; PUBKEY_BYTES]);
            enc_str(&mut p, "csm1addr");
            enc_str(&mut p, r#"{"a":1}"#);
            p.extend_from_slice(&42u64.to_le_bytes());
            if junk {
                p.push(0xFF);
            }
            p.extend_from_slice(&sig);
            p
        };
        assert!(matches!(parse_did_op(&build(false), 8), Some(DidOp::Create { timestamp: 42, .. })));
        assert!(parse_did_op(&build(true), 8).is_none());
    }

    #[test]
    fn truncated_and_oversized_length_rejected() {
        let sig = [7u8; 8];
        let mut p = b"DUPD".to_vec();
        p.extend_from_slice(&u32::MAX.to_le_bytes()); // declared len >> payload
        p.extend_from_slice(b"abc");
        p.extend_from_slice(&sig);
        assert!(parse_did_op(&p, 8).is_none());
        assert!(parse_did_op(b"DUP", 8).is_none());
=======
    fn test_salher_did_create_update_reject_and_deactivate() {
        let hasher = salher::hash_suite::Shake256Suite;
        let sk = salher::MasterSecret([0x41u8; 32]);
        let id = salher::epoch::keygen_epoch(&hasher, &sk);
        let prefix = Prefix::Mainnet;
        let net_id = salher_did_net_id(prefix);

        let csm_address = Address::new(prefix, Version::SignaturelessStark, &id.address).to_string();
        let did = format!("{}{}", DID_PREFIX, csm_address);

        let mut smt = SmtMem::default();
        let mut states = MemDidStates(HashMap::new());
        let noop_legacy = |_: &[u8], _: &[u8], _: &[u8]| false;

        let doc1 = r#"{"service":"https://sahyadri.io"}"#;
        let ch1 = did_stark_challenge_hash("did:create", &did, &csm_address, doc1, 1, 100);
        let (p1, _) = salher::epoch::authorize_epoch(&hasher, &id, &sk, net_id, salher::params::ActionDomain::DidUpdate, 0, 0, false, &ch1, 50_000).unwrap();
        let op1 = DidOp::Create {
            did: did.clone(),
            csm_address: csm_address.clone(),
            document: doc1.to_string(),
            timestamp: 100,
            auth_proof: p1.to_bytes(),
        };

        let (root1, changed1) = compute_block_did_changes(sahyadri_smt::EMPTY, &mut smt, &states, &[op1], 10, prefix, &noop_legacy).unwrap();
        assert_eq!(changed1.len(), 1);
        assert_eq!(changed1[0].version, 1);
        assert!(changed1[0].active);
        for d in changed1 {
            states.0.insert(did_content_hash(&d), d);
        }

        let doc2 = r#"{"service":"https://wallet.sahyadri.io"}"#;
        let ch2 = did_stark_challenge_hash("did:update", &did, &csm_address, doc2, 2, 200);
        let (p2, _) = salher::epoch::authorize_epoch(&hasher, &id, &sk, net_id, salher::params::ActionDomain::DidUpdate, 0, 5, false, &ch2, 50_000).unwrap();
        let op2 = DidOp::Update {
            did: did.clone(),
            document: doc2.to_string(),
            timestamp: 200,
            auth_proof: p2.to_bytes(),
        };

        let (root2, changed2) = compute_block_did_changes(root1, &mut smt, &states, &[op2], 20, prefix, &noop_legacy).unwrap();
        assert_eq!(changed2.len(), 1);
        assert_eq!(changed2[0].version, 2);
        assert_eq!(changed2[0].document, doc2);
        for d in changed2 {
            states.0.insert(did_content_hash(&d), d);
        }

        let bad_sk = salher::MasterSecret([0x99u8; 32]);
        let bad_id = salher::epoch::keygen_epoch(&hasher, &bad_sk);
        let ch3 = did_stark_challenge_hash("did:deactivate", &did, &csm_address, "", 3, 300);
        let (bad_p, _) = salher::epoch::authorize_epoch(&hasher, &bad_id, &bad_sk, net_id, salher::params::ActionDomain::DidUpdate, 0, 2, false, &ch3, 50_000).unwrap();
        let bad_op = DidOp::Deactivate { did: did.clone(), timestamp: 300, auth_proof: bad_p.to_bytes() };
        let (root_bad, changed_bad) = compute_block_did_changes(root2, &mut smt, &states, &[bad_op], 30, prefix, &noop_legacy).unwrap();
        assert_eq!(root_bad, root2);
        assert!(changed_bad.is_empty());

        let (p3, _) = salher::epoch::authorize_epoch(&hasher, &id, &sk, net_id, salher::params::ActionDomain::DidUpdate, 0, 2, true, &ch3, 50_000).unwrap();
        let op3 = DidOp::Deactivate { did: did.clone(), timestamp: 300, auth_proof: p3.to_bytes() };
        let (_root3, changed3) = compute_block_did_changes(root2, &mut smt, &states, &[op3], 31, prefix, &noop_legacy).unwrap();
        assert_eq!(changed3.len(), 1);
        assert!(!changed3[0].active);
        assert_eq!(changed3[0].version, 3);
>>>>>>> Stashed changes
    }
}
