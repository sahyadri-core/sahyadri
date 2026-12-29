use crate::hash_suite::HashSuite;
use crate::params::{
    ActionDomain, DIGEST_BYTES, EPOCH_DEPTH, EPOCH_FULL_MASK, EPOCH_GENESIS_PAYLOAD_BYTES, EPOCH_SLOTS, EPOCH_STEADY_PAYLOAD_BYTES, L,
    N, PROFILE_ID, SALT_BYTES, TARGET_SUM, W,
};
use crate::{
    advance_chains_batched, compute_commitment, ct_eq, derive_leaf, extract_digits, hash_tips, AccountSalt, Address, Commitment,
    MasterSecret, SarasError,
};

const TAG_EPOCH_SALT: &[u8] = b"SARAS_EPOCH_SALT";
const TAG_EPOCH_ADDR: &[u8] = b"SARAS_EPOCH_ADDR";
const TAG_MERKLE_NODE: &[u8] = b"SARAS_EPOCH_MERKLE_NODE";
const TAG_EPOCH_RND: &[u8] = b"SARAS_EPOCH_RND";
const TAG_EPOCH_MSG: &[u8] = b"SARAS_EPOCH_MSG";

const FLAG_ROTATE_EPOCH: u8 = 0x01;

/// On-chain account ratchet state (48 bytes in Account SMT).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountEpochState {
    pub epoch: u64,
    pub epoch_root: Option<Commitment>,
    pub used_bitmap: u64,
}

impl AccountEpochState {
    pub const fn genesis() -> Self {
        Self { epoch: 0, epoch_root: None, used_bitmap: 0 }
    }
}

#[derive(Debug, Clone)]
pub struct EpochIdentity {
    pub salt: AccountSalt,
    pub epoch0_root: Commitment,
    pub address: Address,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SarasEpochPayload {
    pub epoch0_salt: Option<AccountSalt>,
    pub epoch: u64,
    pub slot: u8,
    pub rotate_epoch: bool,
    pub next_epoch_root: Commitment,
    pub merkle_path: [[u8; 32]; EPOCH_DEPTH],
    pub randomizer: [u8; N],
    pub grind_nonce: u64,
    pub reveals: [[u8; N]; L],
}

impl SarasEpochPayload {
    pub fn to_bytes(&self) -> Vec<u8> {
        let cap = if self.epoch0_salt.is_some() { EPOCH_GENESIS_PAYLOAD_BYTES } else { EPOCH_STEADY_PAYLOAD_BYTES };
        let mut out = Vec::with_capacity(cap);
        if let Some(salt) = &self.epoch0_salt {
            out.extend_from_slice(salt);
        }
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.push(self.slot);
        out.push(if self.rotate_epoch { FLAG_ROTATE_EPOCH } else { 0 });
        out.extend_from_slice(&self.next_epoch_root);
        for sib in &self.merkle_path {
            out.extend_from_slice(sib);
        }
        out.extend_from_slice(&self.randomizer);
        out.extend_from_slice(&self.grind_nonce.to_le_bytes());
        for rev in &self.reveals {
            out.extend_from_slice(rev);
        }
        out
    }

    pub fn from_bytes(bytes: &[u8], is_epoch_zero: bool) -> Result<Self, SarasError> {
        let expected = if is_epoch_zero { EPOCH_GENESIS_PAYLOAD_BYTES } else { EPOCH_STEADY_PAYLOAD_BYTES };
        if bytes.len() != expected {
            return Err(SarasError::InvalidPayload);
        }

        let mut offset = 0;
        let epoch0_salt = if is_epoch_zero {
            let mut s = [0u8; SALT_BYTES];
            s.copy_from_slice(&bytes[offset..offset + SALT_BYTES]);
            offset += SALT_BYTES;
            Some(s)
        } else {
            None
        };

        let mut epoch_bytes = [0u8; 8];
        epoch_bytes.copy_from_slice(&bytes[offset..offset + 8]);
        offset += 8;
        let epoch = u64::from_le_bytes(epoch_bytes);
        if is_epoch_zero != (epoch == 0) {
            return Err(SarasError::InvalidPayload);
        }

        let slot = bytes[offset];
        offset += 1;
        if (slot as usize) >= EPOCH_SLOTS {
            return Err(SarasError::InvalidSlot);
        }

        let flags = bytes[offset];
        offset += 1;
        if (flags & !FLAG_ROTATE_EPOCH) != 0 {
            return Err(SarasError::InvalidPayload);
        }
        let rotate_epoch = (flags & FLAG_ROTATE_EPOCH) != 0;

        let mut next_epoch_root = [0u8; 32];
        next_epoch_root.copy_from_slice(&bytes[offset..offset + 32]);
        offset += 32;

        let mut merkle_path = [[0u8; 32]; EPOCH_DEPTH];
        for sib in &mut merkle_path {
            sib.copy_from_slice(&bytes[offset..offset + 32]);
            offset += 32;
        }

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

        Ok(Self { epoch0_salt, epoch, slot, rotate_epoch, next_epoch_root, merkle_path, randomizer, grind_nonce, reveals })
    }
}

#[inline]
fn validate_epoch_state(state: &AccountEpochState) -> Result<(), SarasError> {
    let full_mask = crate::params::EPOCH_FULL_MASK;

    // Only the 16 defined epoch slots may be marked as consumed.
    // A full bitmap is not a stable state: the final slot must rotate
    // the account into the next epoch.
    if (state.used_bitmap & !full_mask) != 0 || state.used_bitmap == full_mask {
        return Err(SarasError::InvalidPayload);
    }

    // Epoch zero is anchored by the address and has no stored
    // post-genesis epoch root. Every later epoch must have one.
    let has_root = state.epoch_root.is_some();

    if (state.epoch == 0 && has_root) || (state.epoch != 0 && !has_root) {
        return Err(SarasError::InvalidPayload);
    }

    Ok(())
}

#[inline]
fn slot_global_index(epoch: u64, slot: u8) -> Result<u64, SarasError> {
    if (slot as usize) >= EPOCH_SLOTS {
        return Err(SarasError::InvalidSlot);
    }
    epoch.checked_mul(EPOCH_SLOTS as u64).and_then(|base| base.checked_add(slot as u64)).ok_or(SarasError::EpochMismatch)
}

#[inline]
fn hash_merkle_node<H: HashSuite>(
    hasher: &H,
    tweak_ctx: &[u8],
    epoch: u64,
    level: u8,
    node_idx: u8,
    left: &[u8; 32],
    right: &[u8; 32],
) -> [u8; 32] {
    let mut out = [0u8; 32];
    hasher.xof(TAG_MERKLE_NODE, &[&[PROFILE_ID, level, node_idx], tweak_ctx, &epoch.to_le_bytes(), left, right], &mut out);
    out
}

pub fn derive_epoch_address<H: HashSuite>(hasher: &H, salt: &AccountSalt, epoch0_root: &Commitment) -> Address {
    let mut addr = [0u8; 32];
    hasher.xof(TAG_EPOCH_ADDR, &[&[PROFILE_ID], salt, epoch0_root], &mut addr);
    addr
}

/// Build the 16-leaf Merkle tree for `epoch` and return `(epoch_root, leaves)`.
fn build_epoch_tree<H: HashSuite>(
    hasher: &H,
    sk: &MasterSecret,
    tweak_ctx: &[u8],
    epoch: u64,
) -> (Commitment, [[u8; 32]; EPOCH_SLOTS]) {
    let mut leaves = [[0u8; 32]; EPOCH_SLOTS];
    for slot in 0..EPOCH_SLOTS {
        let gidx = epoch * (EPOCH_SLOTS as u64) + (slot as u64);
        leaves[slot] = compute_commitment(hasher, sk, tweak_ctx, gidx);
    }

    let mut level_nodes = leaves.to_vec();
    for level in 0..EPOCH_DEPTH {
        let mut next_level = Vec::with_capacity(level_nodes.len() / 2);
        for (i, pair) in level_nodes.chunks_exact(2).enumerate() {
            next_level.push(hash_merkle_node(hasher, tweak_ctx, epoch, level as u8, i as u8, &pair[0], &pair[1]));
        }
        level_nodes = next_level;
    }

    (level_nodes[0], leaves)
}

fn merkle_auth_path<H: HashSuite>(
    hasher: &H,
    tweak_ctx: &[u8],
    epoch: u64,
    leaves: &[[u8; 32]; EPOCH_SLOTS],
    slot: u8,
) -> [[u8; 32]; EPOCH_DEPTH] {
    let mut path = [[0u8; 32]; EPOCH_DEPTH];
    let mut level_nodes = leaves.to_vec();
    let mut idx = slot as usize;

    for level in 0..EPOCH_DEPTH {
        path[level] = level_nodes[idx ^ 1];
        let mut next_level = Vec::with_capacity(level_nodes.len() / 2);
        for (i, pair) in level_nodes.chunks_exact(2).enumerate() {
            next_level.push(hash_merkle_node(hasher, tweak_ctx, epoch, level as u8, i as u8, &pair[0], &pair[1]));
        }
        level_nodes = next_level;
        idx >>= 1;
    }

    path
}

fn reconstruct_merkle_root<H: HashSuite>(
    hasher: &H,
    tweak_ctx: &[u8],
    epoch: u64,
    leaf: &[u8; 32],
    slot: u8,
    path: &[[u8; 32]; EPOCH_DEPTH],
) -> Commitment {
    let mut cur = *leaf;
    let mut idx = slot as usize;
    for level in 0..EPOCH_DEPTH {
        let (left, right) = if (idx & 1) == 0 { (&cur, &path[level]) } else { (&path[level], &cur) };
        cur = hash_merkle_node(hasher, tweak_ctx, epoch, level as u8, (idx >> 1) as u8, left, right);
        idx >>= 1;
    }
    cur
}

/// Derive Epoch-Window identity (salt, epoch_0 Merkle root, and 32-byte address).
pub fn keygen_epoch<H: HashSuite>(hasher: &H, sk: &MasterSecret) -> EpochIdentity {
    let mut salt = [0u8; SALT_BYTES];
    hasher.xof(TAG_EPOCH_SALT, &[&[PROFILE_ID], &sk.0], &mut salt);

    let (epoch0_root, _) = build_epoch_tree(hasher, sk, &salt, 0);
    let address = derive_epoch_address(hasher, &salt, &epoch0_root);

    EpochIdentity { salt, epoch0_root, address }
}

/// Derive a network-isolated master secret from a root secret and `net_id`.
/// Wallets should derive per-network secrets so restoring a seed across mainnet/testnet
/// never reuses one-time hash-chain slots across networks.
pub fn derive_network_secret<H: HashSuite>(hasher: &H, root_sk: &MasterSecret, net_id: u32) -> MasterSecret {
    let mut out = [0u8; 32];
    hasher.xof(b"SAHYADRI/SARAS/NET_SK_V1", &[&[PROFILE_ID], &net_id.to_le_bytes(), &root_sk.0], &mut out);
    MasterSecret(out)
}

/// Derive a network-scoped `(MasterSecret, EpochIdentity)` pair so keys and addresses
/// are cryptographically isolated per `net_id`.
pub fn keygen_epoch_for_network<H: HashSuite>(
    hasher: &H,
    root_sk: &MasterSecret,
    net_id: u32,
) -> (MasterSecret, EpochIdentity) {
    let net_sk = derive_network_secret(hasher, root_sk, net_id);
    let id = keygen_epoch(hasher, &net_sk);
    (net_sk, id)
}

/// Compute `epoch_root` for any epoch (used by wallets for caching and reconciliation).
pub fn epoch_root_at<H: HashSuite>(hasher: &H, id: &EpochIdentity, sk: &MasterSecret, epoch: u64) -> Commitment {
    let tweak_ctx: &[u8] = if epoch == 0 { &id.salt } else { &id.address };
    build_epoch_tree(hasher, sk, tweak_ctx, epoch).0
}

fn derive_epoch_randomizer<H: HashSuite>(
    hasher: &H,
    sk: &MasterSecret,
    net_id: u32,
    domain: ActionDomain,
    addr: &Address,
    epoch: u64,
    slot: u8,
    rotate_epoch: bool,
    body_bytes: &[u8],
    next_epoch_root: &Commitment,
) -> [u8; N] {
    let mut rnd = [0u8; N];
    let flags = if rotate_epoch { FLAG_ROTATE_EPOCH } else { 0 };
    hasher.xof(
        TAG_EPOCH_RND,
        &[
            &[PROFILE_ID, domain as u8, slot, flags],
            &sk.0,
            &net_id.to_le_bytes(),
            addr,
            &epoch.to_le_bytes(),
            body_bytes,
            next_epoch_root,
        ],
        &mut rnd,
    );
    rnd
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn hash_epoch_message<H: HashSuite>(
    hasher: &H,
    net_id: u32,
    domain: ActionDomain,
    addr: &Address,
    epoch: u64,
    slot: u8,
    rotate_epoch: bool,
    randomizer: &[u8; N],
    body_bytes: &[u8],
    next_epoch_root: &Commitment,
    grind_nonce: u64,
    digest_out: &mut [u8; DIGEST_BYTES],
) {
    let flags = if rotate_epoch { FLAG_ROTATE_EPOCH } else { 0 };
    hasher.xof(
        TAG_EPOCH_MSG,
        &[
            &[PROFILE_ID, domain as u8, slot, flags],
            &net_id.to_le_bytes(),
            addr,
            &epoch.to_le_bytes(),
            randomizer,
            body_bytes,
            next_epoch_root,
            &grind_nonce.to_le_bytes(),
        ],
        digest_out,
    );
}

/// Authorize a parallel transaction or Web5 DID operation at `(epoch, slot)`.
/// Slots 0..15 within the same epoch can be broadcast and confirmed in any order.
#[allow(clippy::too_many_arguments)]
pub fn authorize_epoch<H: HashSuite>(
    hasher: &H,
    id: &EpochIdentity,
    sk: &MasterSecret,
    net_id: u32,
    domain: ActionDomain,
    epoch: u64,
    slot: u8,
    rotate_epoch: bool,
    body_bytes: &[u8],
    max_grind_attempts: u64,
) -> Result<(SarasEpochPayload, u64), SarasError> {
    // The tree derives all 16 leaf indices, not only the requested slot.
    let last_slot = (EPOCH_SLOTS - 1) as u8;
    slot_global_index(epoch, last_slot)?;

    // The next epoch root is always included in the authorization.
    // Reject overflow before deriving that tree.
    let next_epoch = epoch.checked_add(1).ok_or(SarasError::EpochMismatch)?;
    slot_global_index(next_epoch, last_slot)?;

    let gidx = slot_global_index(epoch, slot)?;
    let tweak_ctx: &[u8] = if epoch == 0 { &id.salt } else { &id.address };

    let (_, leaves) = build_epoch_tree(hasher, sk, tweak_ctx, epoch);
    let merkle_path = merkle_auth_path(hasher, tweak_ctx, epoch, &leaves, slot);
    let (next_epoch_root, _) = build_epoch_tree(hasher, sk, &id.address, next_epoch);

    let randomizer =
        derive_epoch_randomizer(hasher, sk, net_id, domain, &id.address, epoch, slot, rotate_epoch, body_bytes, &next_epoch_root);

    let mut digest = [0u8; DIGEST_BYTES];
    let mut digits = [0u16; L];
    let mut found_nonce = None;

    for r in 0..max_grind_attempts {
        hash_epoch_message(
            hasher,
            net_id,
            domain,
            &id.address,
            epoch,
            slot,
            rotate_epoch,
            &randomizer,
            body_bytes,
            &next_epoch_root,
            r,
            &mut digest,
        );
        if extract_digits(&digest, &mut digits) == TARGET_SUM {
            found_nonce = Some(r);
            break;
        }
    }

    let grind_nonce = found_nonce.ok_or(SarasError::GrindingExhausted)?;

    let mut reveals = [[0u8; N]; L];
    for j in 0..L {
        reveals[j] = derive_leaf(hasher, sk, tweak_ctx, gidx, j as u16);
    }
    let starts = [0u16; L];
    advance_chains_batched(hasher, tweak_ctx, gidx, &starts, &digits, &mut reveals);

    Ok((
        SarasEpochPayload {
            epoch0_salt: if epoch == 0 { Some(id.salt) } else { None },
            epoch,
            slot,
            rotate_epoch,
            next_epoch_root,
            merkle_path,
            randomizer,
            grind_nonce,
            reveals,
        },
        grind_nonce + 1,
    ))
}

/// Verify an Epoch-Window authorization and return the updated `AccountEpochState`.
/// Executes exact 495 WOTS step hashes + 4 Merkle hashes (~83.5 us on AVX2).
pub fn verify_epoch<H: HashSuite>(
    hasher: &H,
    net_id: u32,
    domain: ActionDomain,
    addr: &Address,
    state: &AccountEpochState,
    body_bytes: &[u8],
    payload: &SarasEpochPayload,
) -> Result<AccountEpochState, SarasError> {
    if payload.epoch != state.epoch {
        return Err(SarasError::EpochMismatch);
    }

    validate_epoch_state(state)?;

    // Keep verifier index bounds identical to the authorization path.
    let last_slot = (EPOCH_SLOTS - 1) as u8;
    slot_global_index(state.epoch, last_slot)?;

    let next_epoch = state.epoch.checked_add(1).ok_or(SarasError::EpochMismatch)?;
    slot_global_index(next_epoch, last_slot)?;

    let gidx = slot_global_index(payload.epoch, payload.slot)?;

    let slot_mask = 1u64 << payload.slot;
    if (state.used_bitmap & slot_mask) != 0 {
        return Err(SarasError::SlotAlreadyUsed);
    }

    let tweak_ctx: &[u8] = match (state.epoch, state.epoch_root.as_ref(), &payload.epoch0_salt) {
        (0, _, Some(salt)) => salt,
        (e, Some(_), None) if e >= 1 => addr,
        _ => return Err(SarasError::InvalidPayload),
    };

    let mut digest = [0u8; DIGEST_BYTES];
    hash_epoch_message(
        hasher,
        net_id,
        domain,
        addr,
        payload.epoch,
        payload.slot,
        payload.rotate_epoch,
        &payload.randomizer,
        body_bytes,
        &payload.next_epoch_root,
        payload.grind_nonce,
        &mut digest,
    );

    let mut digits = [0u16; L];
    if extract_digits(&digest, &mut digits) != TARGET_SUM {
        return Err(SarasError::InvalidDigitSum);
    }

    let mut tips = payload.reveals;
    let ends = [W - 1; L];
    advance_chains_batched(hasher, tweak_ctx, gidx, &digits, &ends, &mut tips);

    let leaf_comm = hash_tips(hasher, tweak_ctx, gidx, &tips);
    let recomputed_root = reconstruct_merkle_root(hasher, tweak_ctx, payload.epoch, &leaf_comm, payload.slot, &payload.merkle_path);

    if state.epoch == 0 && state.epoch_root.is_none() {
        let salt = payload.epoch0_salt.as_ref().unwrap();
        let derived_addr = derive_epoch_address(hasher, salt, &recomputed_root);
        if !ct_eq(&derived_addr, addr) {
            return Err(SarasError::AddressMismatch);
        }
    } else if !ct_eq(&recomputed_root, state.epoch_root.as_ref().unwrap()) {
        return Err(SarasError::CommitmentMismatch);
    }

    let new_bitmap = state.used_bitmap | slot_mask;
    if payload.rotate_epoch || new_bitmap == EPOCH_FULL_MASK {
        Ok(AccountEpochState { epoch: next_epoch, epoch_root: Some(payload.next_epoch_root), used_bitmap: 0 })
    } else {
        Ok(AccountEpochState {
            epoch: state.epoch,
            epoch_root: if state.epoch == 0 { None } else { Some(recomputed_root) },
            used_bitmap: new_bitmap,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_state_rejects_noncanonical_values() {
        let genesis = AccountEpochState::genesis();
        assert!(validate_epoch_state(&genesis).is_ok());

        let mut high_bitmap = AccountEpochState::genesis();
        high_bitmap.used_bitmap = crate::params::EPOCH_FULL_MASK + 1;
        assert!(matches!(validate_epoch_state(&high_bitmap), Err(SarasError::InvalidPayload)));

        let mut full_bitmap = AccountEpochState::genesis();
        full_bitmap.used_bitmap = crate::params::EPOCH_FULL_MASK;
        assert!(matches!(validate_epoch_state(&full_bitmap), Err(SarasError::InvalidPayload)));

        let epoch_zero_with_root = AccountEpochState { epoch: 0, epoch_root: Some([0u8; 32]), used_bitmap: 0 };
        assert!(matches!(validate_epoch_state(&epoch_zero_with_root), Err(SarasError::InvalidPayload)));

        let epoch_one_without_root = AccountEpochState { epoch: 1, epoch_root: None, used_bitmap: 0 };
        assert!(matches!(validate_epoch_state(&epoch_one_without_root), Err(SarasError::InvalidPayload)));

        let valid_epoch_one = AccountEpochState { epoch: 1, epoch_root: Some([0u8; 32]), used_bitmap: 0 };
        assert!(validate_epoch_state(&valid_epoch_one).is_ok());
    }

    #[test]
    fn authorize_epoch_rejects_unrepresentable_next_epoch_tree() {
        let hasher = Shake256Suite;
        let sk = MasterSecret([0x42u8; 32]);
        let id = keygen_epoch(&hasher, &sk);

        let last_representable_epoch = u64::MAX / (EPOCH_SLOTS as u64);

        let result = authorize_epoch(
            &hasher,
            &id,
            &sk,
            0,
            crate::params::ActionDomain::PaymentTx,
            last_representable_epoch,
            0,
            false,
            b"overflow-regression",
            1,
        );

        assert!(matches!(result, Err(SarasError::EpochMismatch)));
    }
    use crate::hash_suite::Shake256Suite;
    use sha3::{
        digest::{ExtendableOutput, Update, XofReader},
        Shake256,
    };

    struct ScalarRef;
    impl HashSuite for ScalarRef {
        fn xof(&self, domain_tag: &[u8], parts: &[&[u8]], out: &mut [u8]) {
            let mut h = Shake256::default();
            h.update(domain_tag);
            for p in parts {
                h.update(p);
            }
            h.finalize_xof().read(out);
        }
    }

    #[test]
    fn test_epoch_16_parallel_out_of_order_and_auto_rotate() {
        let hasher = Shake256Suite;
        let sk = MasterSecret([0x77u8; 32]);
        let net_id = 0x53414859;
        let id = keygen_epoch(&hasher, &sk);

        // Pre-authorize all 16 slots (mixing PaymentTx and DidUpdate)
        let mut payloads = Vec::with_capacity(EPOCH_SLOTS);
        for slot in 0..EPOCH_SLOTS {
            let domain = if slot % 4 == 0 { ActionDomain::DidUpdate } else { ActionDomain::PaymentTx };
            let body = format!("parallel-op-epoch0-slot-{slot}").into_bytes();
            let (p, _) = authorize_epoch(&hasher, &id, &sk, net_id, domain, 0, slot as u8, false, &body, 50_000)
                .expect("authorize epoch 0 failed");
            let raw = p.to_bytes();
            assert_eq!(raw.len(), EPOCH_GENESIS_PAYLOAD_BYTES);
            assert_eq!(SarasEpochPayload::from_bytes(&raw, true).unwrap(), p);
            payloads.push((slot as u8, domain, body, p));
        }

        // Apply all 16 slots completely out-of-order (starting at slot 11!)
        let order: [usize; 16] = [11, 0, 15, 3, 7, 1, 14, 2, 9, 5, 13, 4, 8, 6, 12, 10];
        let mut state = AccountEpochState::genesis();

        for (step, &slot_idx) in order.iter().enumerate() {
            let (_, domain, ref body, ref payload) = payloads[slot_idx];
            state = verify_epoch(&hasher, net_id, domain, &id.address, &state, body, payload).expect("out-of-order verify failed");

            if step < EPOCH_SLOTS - 1 {
                assert_eq!(state.epoch, 0);
                assert_ne!(state.used_bitmap & (1u64 << slot_idx), 0);
                // Replaying the same slot must fail immediately
                assert_eq!(
                    verify_epoch(&hasher, net_id, domain, &id.address, &state, body, payload),
                    Err(SarasError::SlotAlreadyUsed)
                );
            } else {
                // 16th slot fills bitmap -> automatic rotation to epoch 1!
                assert_eq!(state.epoch, 1);
                assert_eq!(state.used_bitmap, 0);
                assert_eq!(state.epoch_root, Some(epoch_root_at(&hasher, &id, &sk, 1)));
            }
        }

        // Epoch 1 steady-state spend + explicit early rotation to Epoch 2
        let body_e1 = b"epoch1-early-rotate-tx";
        let (p_e1, _) = authorize_epoch(&hasher, &id, &sk, net_id, ActionDomain::PaymentTx, 1, 5, true, body_e1, 50_000).unwrap();
        let raw_e1 = p_e1.to_bytes();
        assert_eq!(raw_e1.len(), EPOCH_STEADY_PAYLOAD_BYTES);
        assert_eq!(SarasEpochPayload::from_bytes(&raw_e1, false).unwrap(), p_e1);

        // Cross-domain rejection
        assert!(verify_epoch(&hasher, net_id, ActionDomain::DidUpdate, &id.address, &state, body_e1, &p_e1).is_err());

        let state_e2 = verify_epoch(&hasher, net_id, ActionDomain::PaymentTx, &id.address, &state, body_e1, &p_e1)
            .expect("epoch 1 verify + early rotate failed");

        assert_eq!(state_e2.epoch, 2);
        assert_eq!(state_e2.used_bitmap, 0);
        assert_eq!(state_e2.epoch_root, Some(epoch_root_at(&hasher, &id, &sk, 2)));

        // Old epoch 1 payload must fail on epoch 2
        assert_eq!(
            verify_epoch(&hasher, net_id, ActionDomain::PaymentTx, &id.address, &state_e2, body_e1, &p_e1),
            Err(SarasError::EpochMismatch)
        );
    }

    #[test]
    fn test_epoch_avx2_parity_with_scalar() {
        let avx2 = Shake256Suite;
        let scalar = ScalarRef;
        let sk = MasterSecret([0x5Au8; 32]);
        let net_id = 0x53414859;

        let id_a = keygen_epoch(&avx2, &sk);
        let id_s = keygen_epoch(&scalar, &sk);
        assert_eq!(id_a.address, id_s.address);
        assert_eq!(id_a.epoch0_root, id_s.epoch0_root);

        let body = b"avx2-epoch-parity-check";
        let (pa, _) = authorize_epoch(&avx2, &id_a, &sk, net_id, ActionDomain::PaymentTx, 0, 9, false, body, 50_000).unwrap();
        let (ps, _) = authorize_epoch(&scalar, &id_s, &sk, net_id, ActionDomain::PaymentTx, 0, 9, false, body, 50_000).unwrap();
        assert_eq!(pa.to_bytes(), ps.to_bytes());

        let sa =
            verify_epoch(&avx2, net_id, ActionDomain::PaymentTx, &id_a.address, &AccountEpochState::genesis(), body, &pa).unwrap();
        let ss =
            verify_epoch(&scalar, net_id, ActionDomain::PaymentTx, &id_s.address, &AccountEpochState::genesis(), body, &ps).unwrap();
        assert_eq!(sa, ss);
    }
}

#[cfg(test)]
mod network_isolation_tests {
    use super::*;
    use crate::hash_suite::Shake256Suite;

    #[test]
    fn network_isolated_keygen_prevents_cross_network_key_reuse() {
        let hasher = Shake256Suite;
        let root_sk = MasterSecret([0x5Au8; 32]);
        let (sk_main, id_main) = keygen_epoch_for_network(&hasher, &root_sk, 1);
        let (sk_test, id_test) = keygen_epoch_for_network(&hasher, &root_sk, 2);

        assert_ne!(sk_main.0, sk_test.0);
        assert_ne!(id_main.salt, id_test.salt);
        assert_ne!(id_main.epoch0_root, id_test.epoch0_root);
        assert_ne!(id_main.address, id_test.address);
    }
}
