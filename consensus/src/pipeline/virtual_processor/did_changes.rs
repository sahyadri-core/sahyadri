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
use sahyadri_addresses::{Address, Prefix, Version};
use sahyadri_database::prelude::StoreError;
use sahyadri_hashes::Hash;
use sahyadri_plonky3::signatureless_auth::{decode_signatureless_auth_proof, verify_signatureless_auth};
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

pub fn verify_did_stark_proof(sender_addr: &[u8; 32], challenge_hash: &[u8; 32], proof_bytes: &[u8]) -> bool {
    let Ok(proof) = decode_signatureless_auth_proof(proof_bytes) else {
        return false;
    };
    verify_signatureless_auth(sender_addr, challenge_hash, &proof).is_ok()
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
    ops: &[DidOp],
    daa_score: u64,
    prefix: Prefix,
    _legacy_verify: &dyn Fn(&[u8], &[u8], &[u8]) -> bool,
) -> Result<(H256, Vec<DidDocument>), DidError> {
    const MAX_DID_OPS_PER_BLOCK: usize = 100;
    let ops: &[DidOp] = if ops.len() > MAX_DID_OPS_PER_BLOCK { &ops[..MAX_DID_OPS_PER_BLOCK] } else { ops };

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
                if !verify_did_stark_proof(&sender_addr, &challenge, auth_proof) {
                    log::debug!("SAHYADRI DID_STARK: STARK auth failed on create for {}", did);
                    continue;
                }
                touched.insert(
                    did.clone(),
                    DidDocument {
                        did: did.clone(),
                        csm_address: csm_address.clone(),
                        public_key: String::new(), // Zero public key stored on-chain
                        document: document.clone(),
                        purposes: vec!["authentication".to_string(), "zkPreimageAuth".to_string()],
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
                if !verify_did_stark_proof(&sender_addr, &challenge, auth_proof) {
                    log::debug!("SAHYADRI DID_STARK: STARK auth failed on update for {}", did);
                    continue;
                }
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
                if !verify_did_stark_proof(&sender_addr, &challenge, auth_proof) {
                    log::debug!("SAHYADRI DID_STARK: STARK auth failed on deactivate for {}", did);
                    continue;
                }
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
    use sahyadri_plonky3::signatureless_auth::{
        derive_signatureless_address, encode_signatureless_auth_proof, prove_signatureless_auth,
    };
    use sahyadri_smt::{EMPTY, MemStore};

    #[derive(Default)]
    struct MockStates(HashMap<Hash, DidDocument>);
    impl DidStatesReader for MockStates {
        fn get_did_state(&self, h: Hash) -> Result<Option<DidDocument>, StoreError> {
            Ok(self.0.get(&h).cloned())
        }
    }

    #[test]
    fn signatureless_did_create_update_deactivate_e2e() {
        let sk = [0x5Au8; 64];
        let raw_addr = derive_signatureless_address(&sk);
        let addr_obj = Address::new(Prefix::Testnet, Version::SignaturelessStark, &raw_addr);
        let csm_address = addr_obj.to_string();
        assert!(csm_address.starts_with("csmtest1s"), "got {}", csm_address);
        let did = format!("did:sahyadri:{}", csm_address);

        let doc_v1 = r#"{"@context":["https://www.w3.org/ns/did/v1"],"auth":"zk-stark"}"#.to_string();
        let ch1 = did_stark_challenge_hash("did:create", &did, &csm_address, &doc_v1, 1, 1000);
        let p1 = encode_signatureless_auth_proof(&prove_signatureless_auth(&sk, &raw_addr, &ch1).unwrap()).unwrap();

        let create =
            DidOp::Create { did: did.clone(), csm_address: csm_address.clone(), document: doc_v1, timestamp: 1000, auth_proof: p1 };
        let wire = serialize_did_op(&create);
        let parsed = parse_did_op(&wire, 0).expect("must parse DCRT_STARK");

        let mut smt = MemStore::default();
        let mut states = MockStates::default();
        let dummy_verify = |_: &[u8], _: &[u8], _: &[u8]| false;

        let (root1, docs1) =
            compute_block_did_changes(EMPTY, &mut smt, &states, &[parsed], 10, Prefix::Testnet, &dummy_verify).unwrap();
        assert_eq!(docs1.len(), 1);
        assert!(docs1[0].public_key.is_empty());
        assert!(docs1[0].active);
        states.0.insert(did_content_hash(&docs1[0]), docs1[0].clone());

        // Update DID with STARK proof
        let doc_v2 = r#"{"@context":["https://www.w3.org/ns/did/v1"],"service":"dwn"}"#.to_string();
        let ch2 = did_stark_challenge_hash("did:update", &did, &csm_address, &doc_v2, 2, 1010);
        let p2 = encode_signatureless_auth_proof(&prove_signatureless_auth(&sk, &raw_addr, &ch2).unwrap()).unwrap();
        let upd = DidOp::Update { did: did.clone(), document: doc_v2, timestamp: 1010, auth_proof: p2 };
        let (root2, docs2) = compute_block_did_changes(root1, &mut smt, &states, &[upd], 20, Prefix::Testnet, &dummy_verify).unwrap();
        assert_eq!(docs2.len(), 1);
        assert_eq!(docs2[0].version, 2);
        assert_ne!(root1, root2);
        states.0.insert(did_content_hash(&docs2[0]), docs2[0].clone());

        // Attacker with wrong sk is rejected
        let bad_sk = [0x99u8; 64];
        let bad_addr = derive_signatureless_address(&bad_sk);
        let ch3 = did_stark_challenge_hash("did:deactivate", &did, &csm_address, "", 3, 1020);
        let bad_p = encode_signatureless_auth_proof(&prove_signatureless_auth(&bad_sk, &bad_addr, &ch3).unwrap()).unwrap();
        let bad_dec = DidOp::Deactivate { did: did.clone(), timestamp: 1020, auth_proof: bad_p };
        let (root3, docs3) =
            compute_block_did_changes(root2, &mut smt, &states, &[bad_dec], 30, Prefix::Testnet, &dummy_verify).unwrap();
        assert!(docs3.is_empty());
        assert_eq!(root2, root3);
    }
}
