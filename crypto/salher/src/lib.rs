pub mod hash_suite;
pub mod keccak_x4;
pub mod encoding;
pub mod epoch;
pub mod journal;
pub mod params;

use hash_suite::HashSuite;
use params::{
    ActionDomain, DIGEST_BYTES, FIRST_SPEND_PAYLOAD_BYTES, L, N, PROFILE_ID, SALT_BYTES,
    STEADY_PAYLOAD_BYTES, TARGET_SUM, W,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

const TAG_SALT: &[u8] = b"SALHER_SALT_v1";
const TAG_ADDR: &[u8] = b"SALHER_ADDR_v1";
const TAG_LEAF: &[u8] = b"SALHER_LEAF_v1";
const TAG_STEP: &[u8] = b"SALHER_STEP_v1";
const TAG_COMM: &[u8] = b"SALHER_COMM_v1";
const TAG_RND: &[u8] = b"SALHER_RND_v1";
const TAG_MSG: &[u8] = b"SALHER_MSG_v1";

pub type Commitment = [u8; 32];
pub type Address = [u8; 32];
pub type AccountSalt = [u8; SALT_BYTES];

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterSecret(pub [u8; 32]);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SalherError {
    StateIndexMismatch,
    InvalidPayload,
    InvalidDigitSum,
    CommitmentMismatch,
    AddressMismatch,
    GrindingExhausted,
    EpochMismatch,
    InvalidSlot,
    SlotAlreadyUsed,
}

#[derive(Debug, Clone)]
pub struct AccountIdentity {
    pub salt: AccountSalt,
    pub c0: Commitment,
    pub address: Address,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SalherPayload {
    pub first_spend_salt: Option<AccountSalt>,
    pub next_commitment: Commitment,
    pub randomizer: [u8; N],
    pub grind_nonce: u64,
    pub reveals: [[u8; N]; L],
}

impl SalherPayload {
    pub fn to_bytes(&self) -> Vec<u8> {
        let cap = if self.first_spend_salt.is_some() {
            FIRST_SPEND_PAYLOAD_BYTES
        } else {
            STEADY_PAYLOAD_BYTES
        };
        let mut out = Vec::with_capacity(cap);
        if let Some(salt) = &self.first_spend_salt {
            out.extend_from_slice(salt);
        }
        out.extend_from_slice(&self.next_commitment);
        out.extend_from_slice(&self.randomizer);
        out.extend_from_slice(&self.grind_nonce.to_le_bytes());
        for rev in &self.reveals {
            out.extend_from_slice(rev);
        }
        out
    }

    pub fn from_bytes(bytes: &[u8], is_first_spend: bool) -> Result<Self, SalherError> {
        let expected = if is_first_spend {
            FIRST_SPEND_PAYLOAD_BYTES
        } else {
            STEADY_PAYLOAD_BYTES
        };
        if bytes.len() != expected {
            return Err(SalherError::InvalidPayload);
        }

        let mut offset = 0;
        let first_spend_salt = if is_first_spend {
            let mut s = [0u8; SALT_BYTES];
            s.copy_from_slice(&bytes[offset..offset + SALT_BYTES]);
            offset += SALT_BYTES;
            Some(s)
        } else {
            None
        };

        let mut next_commitment = [0u8; 32];
        next_commitment.copy_from_slice(&bytes[offset..offset + 32]);
        offset += 32;

        let mut randomizer = [0u8; N];
        randomizer.copy_from_slice(&bytes[offset..offset + N]);
        offset += N;

        let mut nonce_bytes = [0u8; 8];
        nonce_bytes.copy_from_slice(&bytes[offset..offset + 8]);
        offset += 8;
        let grind_nonce = u64::from_le_bytes(nonce_bytes);

        let mut reveals = [[0u8; N]; L];
        for rev in &mut reveals {
            rev.copy_from_slice(&bytes[offset..offset + N]);
            offset += N;
        }

        Ok(Self {
            first_spend_salt,
            next_commitment,
            randomizer,
            grind_nonce,
            reveals,
        })
    }
}

/// Derive account salt, initial commitment C_0, and address = H(domain, profile, salt, C_0).
pub fn keygen<H: HashSuite>(hasher: &H, sk: &MasterSecret) -> AccountIdentity {
    let mut salt = [0u8; SALT_BYTES];
    hasher.xof(TAG_SALT, &[&[PROFILE_ID], &sk.0], &mut salt);

    let c0 = compute_commitment(hasher, sk, &salt, 0);
    let address = derive_address(hasher, &salt, &c0);

    AccountIdentity { salt, c0, address }
}

/// Compute account commitment C_i for any state index (used for chain reconciliation).
pub fn commitment_at<H: HashSuite>(
    hasher: &H,
    id: &AccountIdentity,
    sk: &MasterSecret,
    state_index: u64,
) -> Commitment {
    let tweak_ctx: &[u8] = if state_index == 0 { &id.salt } else { &id.address };
    compute_commitment(hasher, sk, tweak_ctx, state_index)
}

pub fn derive_address<H: HashSuite>(
    hasher: &H,
    salt: &AccountSalt,
    c0: &Commitment,
) -> Address {
    let mut addr = [0u8; 32];
    hasher.xof(TAG_ADDR, &[&[PROFILE_ID], salt, c0], &mut addr);
    addr
}

#[inline]
pub(crate) fn derive_leaf<H: HashSuite>(
    hasher: &H,
    sk: &MasterSecret,
    tweak_ctx: &[u8],
    state_index: u64,
    chain_idx: u16,
) -> [u8; N] {
    let mut leaf = [0u8; N];
    hasher.xof(
        TAG_LEAF,
        &[
            &[PROFILE_ID],
            &sk.0,
            tweak_ctx,
            &state_index.to_le_bytes(),
            &chain_idx.to_le_bytes(),
        ],
        &mut leaf,
    );
    leaf
}

/// Greedy 4-lane scheduler: keeps all 4 AVX2 lanes saturated (~124 ticks for 495 steps).
pub(crate) fn advance_chains_batched<H: HashSuite>(
    hasher: &H,
    tweak_ctx: &[u8],
    state_index: u64,
    starts: &[u16; L],
    ends: &[u16; L],
    values: &mut [[u8; N]; L],
) {
    // Queue indices of chains that need >= 1 step, sorted longest-first for optimal lane packing
    let mut queue = [0usize; L];
    let mut q_len = 0usize;
    for j in 0..L {
        if starts[j] < ends[j] {
            queue[q_len] = j;
            q_len += 1;
        }
    }
    queue[..q_len].sort_unstable_by(|&a, &b| (ends[b] - starts[b]).cmp(&(ends[a] - starts[a])));

    let mut q_pos = 0usize;
    let mut active = [false; 4];
    let mut slot_j = [0u16; 4];
    let mut slot_k = [0u16; 4];
    let mut slot_end = [0u16; 4];
    let mut slot_val = [[0u8; N]; 4];
    let mut out_val = [[0u8; N]; 4];

    for s in 0..4 {
        if q_pos < q_len {
            let j = queue[q_pos];
            q_pos += 1;
            active[s] = true;
            slot_j[s] = j as u16;
            slot_k[s] = starts[j];
            slot_end[s] = ends[j];
            slot_val[s] = values[j];
        }
    }

    while active[0] || active[1] || active[2] || active[3] {
        hasher.step_x4(
            TAG_STEP,
            PROFILE_ID,
            tweak_ctx,
            state_index,
            &slot_j,
            &slot_k,
            &slot_val,
            &mut out_val,
        );

        for s in 0..4 {
            if !active[s] {
                continue;
            }
            slot_val[s] = out_val[s];
            slot_k[s] += 1;

            if slot_k[s] == slot_end[s] {
                values[slot_j[s] as usize] = slot_val[s];
                if q_pos < q_len {
                    let j = queue[q_pos];
                    q_pos += 1;
                    slot_j[s] = j as u16;
                    slot_k[s] = starts[j];
                    slot_end[s] = ends[j];
                    slot_val[s] = values[j];
                } else {
                    active[s] = false;
                }
            }
        }
    }

    for v in &mut slot_val {
        v.zeroize();
    }
    for v in &mut out_val {
        v.zeroize();
    }
}

pub(crate) fn hash_tips<H: HashSuite>(
    hasher: &H,
    tweak_ctx: &[u8],
    state_index: u64,
    tips: &[[u8; N]; L],
) -> Commitment {
    let mut flat = [0u8; L * N];
    for j in 0..L {
        flat[j * N..(j + 1) * N].copy_from_slice(&tips[j]);
    }
    let mut comm = [0u8; 32];
    hasher.xof(
        TAG_COMM,
        &[&[PROFILE_ID], tweak_ctx, &state_index.to_le_bytes(), &flat],
        &mut comm,
    );
    comm
}

pub(crate) fn compute_commitment<H: HashSuite>(
    hasher: &H,
    sk: &MasterSecret,
    tweak_ctx: &[u8],
    state_index: u64,
) -> Commitment {
    let mut values = [[0u8; N]; L];
    for j in 0..L {
        values[j] = derive_leaf(hasher, sk, tweak_ctx, state_index, j as u16);
    }
    let starts = [0u16; L];
    let ends = [W - 1; L];
    advance_chains_batched(hasher, tweak_ctx, state_index, &starts, &ends, &mut values);
    let comm = hash_tips(hasher, tweak_ctx, state_index, &values);
    for v in &mut values {
        v.zeroize();
    }
    comm
}

/// Branchless nibble extraction: 33 digest bytes -> 66 exact 4-bit digits.
#[inline]
pub(crate) fn extract_digits(digest: &[u8; DIGEST_BYTES], digits: &mut [u16; L]) -> u32 {
    let mut sum = 0u32;
    for (i, &byte) in digest.iter().enumerate() {
        let hi = (byte >> 4) as u16;
        let lo = (byte & 0x0F) as u16;
        digits[2 * i] = hi;
        digits[2 * i + 1] = lo;
        sum += (hi + lo) as u32;
    }
    sum
}

fn derive_deterministic_randomizer<H: HashSuite>(
    hasher: &H,
    sk: &MasterSecret,
    net_id: u32,
    domain: ActionDomain,
    addr: &Address,
    state_index: u64,
    body_bytes: &[u8],
    next_commitment: &Commitment,
) -> [u8; N] {
    let mut rnd = [0u8; N];
    hasher.xof(
        TAG_RND,
        &[
            &[PROFILE_ID, domain as u8],
            &sk.0,
            &net_id.to_le_bytes(),
            addr,
            &state_index.to_le_bytes(),
            body_bytes,
            next_commitment,
        ],
        &mut rnd,
    );
    rnd
}

#[inline]
fn hash_message<H: HashSuite>(
    hasher: &H,
    net_id: u32,
    domain: ActionDomain,
    addr: &Address,
    state_index: u64,
    randomizer: &[u8; N],
    body_bytes: &[u8],
    next_commitment: &Commitment,
    grind_nonce: u64,
    digest_out: &mut [u8; DIGEST_BYTES],
) {
    hasher.xof(
        TAG_MSG,
        &[
            &[PROFILE_ID, domain as u8],
            &net_id.to_le_bytes(),
            addr,
            &state_index.to_le_bytes(),
            randomizer,
            body_bytes,
            next_commitment,
            &grind_nonce.to_le_bytes(),
        ],
        digest_out,
    );
}

/// Deterministic one-time authorization for CSM transactions or Web5 DID/VC operations.
/// Wallet must persist (state_index, body_hash, RESERVED) in atomic WAL before calling.
pub fn authorize<H: HashSuite>(
    hasher: &H,
    id: &AccountIdentity,
    sk: &MasterSecret,
    net_id: u32,
    domain: ActionDomain,
    state_index: u64,
    body_bytes: &[u8],
    max_grind_attempts: u64,
) -> Result<(SalherPayload, u64), SalherError> {
    let next_commitment = compute_commitment(hasher, sk, &id.address, state_index + 1);

    let randomizer = derive_deterministic_randomizer(
        hasher,
        sk,
        net_id,
        domain,
        &id.address,
        state_index,
        body_bytes,
        &next_commitment,
    );

    let mut digest = [0u8; DIGEST_BYTES];
    let mut digits = [0u16; L];
    let mut found_nonce = None;

    for r in 0..max_grind_attempts {
        hash_message(
            hasher,
            net_id,
            domain,
            &id.address,
            state_index,
            &randomizer,
            body_bytes,
            &next_commitment,
            r,
            &mut digest,
        );
        if extract_digits(&digest, &mut digits) == TARGET_SUM {
            found_nonce = Some(r);
            break;
        }
    }

    let grind_nonce = found_nonce.ok_or(SalherError::GrindingExhausted)?;
    let tweak_ctx: &[u8] = if state_index == 0 { &id.salt } else { &id.address };

    let mut reveals = [[0u8; N]; L];
    for j in 0..L {
        reveals[j] = derive_leaf(hasher, sk, tweak_ctx, state_index, j as u16);
    }
    let starts = [0u16; L];
    advance_chains_batched(hasher, tweak_ctx, state_index, &starts, &digits, &mut reveals);

    Ok((
        SalherPayload {
            first_spend_salt: if state_index == 0 { Some(id.salt) } else { None },
            next_commitment,
            randomizer,
            grind_nonce,
            reveals,
        },
        grind_nonce + 1,
    ))
}

/// Deterministic constant-work (495 step hashes) verification for Payments and Web5 DID/VC.
pub fn verify<H: HashSuite>(
    hasher: &H,
    net_id: u32,
    domain: ActionDomain,
    addr: &Address,
    onchain_index: u64,
    onchain_comm: Option<&Commitment>,
    tx_index: u64,
    body_bytes: &[u8],
    payload: &SalherPayload,
) -> Result<Commitment, SalherError> {
    if tx_index != onchain_index {
        return Err(SalherError::StateIndexMismatch);
    }

    let tweak_ctx: &[u8] = match (onchain_index, onchain_comm, &payload.first_spend_salt) {
        (0, None, Some(salt)) => salt,
        (i, Some(_), None) if i >= 1 => addr,
        _ => return Err(SalherError::InvalidPayload),
    };

    let mut digest = [0u8; DIGEST_BYTES];
    hash_message(
        hasher,
        net_id,
        domain,
        addr,
        onchain_index,
        &payload.randomizer,
        body_bytes,
        &payload.next_commitment,
        payload.grind_nonce,
        &mut digest,
    );

    let mut digits = [0u16; L];
    if extract_digits(&digest, &mut digits) != TARGET_SUM {
        return Err(SalherError::InvalidDigitSum);
    }

    let mut tips = payload.reveals;
    let ends = [W - 1; L];
    advance_chains_batched(hasher, tweak_ctx, onchain_index, &digits, &ends, &mut tips);

    let recomputed_comm = hash_tips(hasher, tweak_ctx, onchain_index, &tips);

    if onchain_index == 0 {
        let salt = payload.first_spend_salt.as_ref().unwrap();
        let derived_addr = derive_address(hasher, salt, &recomputed_comm);
        if !ct_eq(&derived_addr, addr) {
            return Err(SalherError::AddressMismatch);
        }
    } else if !ct_eq(&recomputed_comm, onchain_comm.unwrap()) {
        return Err(SalherError::CommitmentMismatch);
    }

    Ok(payload.next_commitment)
}

#[inline]
pub(crate) fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash_suite::Shake256Suite;
    use sha3::{
        digest::{ExtendableOutput, Update, XofReader},
        Shake256,
    };

    /// Pure scalar reference hasher to prove AVX2 produces bit-for-bit identical bytes.
    struct ScalarShake256Ref;
    impl HashSuite for ScalarShake256Ref {
        fn xof(&self, domain_tag: &[u8], parts: &[&[u8]], out: &mut [u8]) {
            let mut hasher = Shake256::default();
            hasher.update(domain_tag);
            for part in parts {
                hasher.update(part);
            }
            hasher.finalize_xof().read(out);
        }
    }

    #[test]
    fn test_avx2_bit_exact_with_scalar_reference() {
        let avx2 = Shake256Suite;
        let scalar = ScalarShake256Ref;
        let sk = MasterSecret([0x42u8; 32]);
        let net_id = 0x53414859;

        let id_avx = keygen(&avx2, &sk);
        let id_ref = keygen(&scalar, &sk);
        assert_eq!(id_avx.salt, id_ref.salt);
        assert_eq!(id_avx.c0, id_ref.c0);
        assert_eq!(id_avx.address, id_ref.address);

        let tx0 = b"csm:transfer:avx2_parity_check_0";
        let (p0_avx, _) = authorize(&avx2, &id_avx, &sk, net_id, ActionDomain::PaymentTx, 0, tx0, 50_000).unwrap();
        let (p0_ref, _) = authorize(&scalar, &id_ref, &sk, net_id, ActionDomain::PaymentTx, 0, tx0, 50_000).unwrap();
        assert_eq!(p0_avx.to_bytes(), p0_ref.to_bytes());

        let c1_avx = verify(&avx2, net_id, ActionDomain::PaymentTx, &id_avx.address, 0, None, 0, tx0, &p0_avx).unwrap();
        let c1_ref = verify(&scalar, net_id, ActionDomain::PaymentTx, &id_ref.address, 0, None, 0, tx0, &p0_ref).unwrap();
        assert_eq!(c1_avx, c1_ref);

        let tx1 = b"did:sahyadri:avx2_parity_check_1";
        let (p1_avx, _) = authorize(&avx2, &id_avx, &sk, net_id, ActionDomain::DidUpdate, 1, tx1, 50_000).unwrap();
        let (p1_ref, _) = authorize(&scalar, &id_ref, &sk, net_id, ActionDomain::DidUpdate, 1, tx1, 50_000).unwrap();
        assert_eq!(p1_avx.to_bytes(), p1_ref.to_bytes());

        let c2_avx = verify(&avx2, net_id, ActionDomain::DidUpdate, &id_avx.address, 1, Some(&c1_avx), 1, tx1, &p1_avx).unwrap();
        let c2_ref = verify(&scalar, net_id, ActionDomain::DidUpdate, &id_ref.address, 1, Some(&c1_ref), 1, tx1, &p1_ref).unwrap();
        assert_eq!(c2_avx, c2_ref);
    }

    #[test]
    fn test_salher_tx_and_web5_did_flow() {
        let hasher = Shake256Suite;
        let sk = MasterSecret([0x99u8; 32]);
        let net_id = 0x53414859;
        let id = keygen(&hasher, &sk);

        let tx0 = b"csm:transfer:to=0xdeadbeef:amount=50000:fee=10";
        let (p0, _) = authorize(&hasher, &id, &sk, net_id, ActionDomain::PaymentTx, 0, tx0, 50_000)
            .expect("auth 0 failed");
        let (p0_dup, _) =
            authorize(&hasher, &id, &sk, net_id, ActionDomain::PaymentTx, 0, tx0, 50_000)
                .expect("auth 0 dup failed");

        let raw0 = p0.to_bytes();
        assert_eq!(raw0, p0_dup.to_bytes());
        assert_eq!(raw0.len(), FIRST_SPEND_PAYLOAD_BYTES);
        assert_eq!(SalherPayload::from_bytes(&raw0, true).unwrap(), p0);

        assert!(verify(
            &hasher,
            net_id,
            ActionDomain::DidUpdate,
            &id.address,
            0,
            None,
            0,
            tx0,
            &p0
        )
        .is_err());

        let c1 = verify(
            &hasher,
            net_id,
            ActionDomain::PaymentTx,
            &id.address,
            0,
            None,
            0,
            tx0,
            &p0,
        )
        .expect("verify 0 failed");

        let did_op = b"did:sahyadri:update:vc_endpoint=https://node.sahyadri.io";
        let (p1, _) =
            authorize(&hasher, &id, &sk, net_id, ActionDomain::DidUpdate, 1, did_op, 50_000)
                .expect("auth 1 failed");
        let raw1 = p1.to_bytes();
        assert_eq!(raw1.len(), STEADY_PAYLOAD_BYTES);
        assert_eq!(SalherPayload::from_bytes(&raw1, false).unwrap(), p1);

        let mut bad_did = did_op.to_vec();
        bad_did[5] ^= 0xFF;
        assert!(verify(
            &hasher,
            net_id,
            ActionDomain::DidUpdate,
            &id.address,
            1,
            Some(&c1),
            1,
            &bad_did,
            &p1
        )
        .is_err());

        let c2 = verify(
            &hasher,
            net_id,
            ActionDomain::DidUpdate,
            &id.address,
            1,
            Some(&c1),
            1,
            did_op,
            &p1,
        )
        .expect("verify 1 failed");

        assert_eq!(
            verify(
                &hasher,
                net_id,
                ActionDomain::DidUpdate,
                &id.address,
                2,
                Some(&c2),
                1,
                did_op,
                &p1
            ),
            Err(SalherError::StateIndexMismatch)
        );
    }
}
