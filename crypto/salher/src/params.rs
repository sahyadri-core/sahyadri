/// SALHER-256-W16 protocol parameters.
pub const PROFILE_ID: u8 = 0x10;
pub const N: usize = 32;            // 256-bit chain elements
pub const L: usize = 66;            // 66 parallel chains
pub const W: u16 = 16;              // 4-bit digits (0..=15)
pub const TARGET_SUM: u32 = 495;    // Constant-sum invariant S = (66 * 15) / 2
pub const DIGEST_BYTES: usize = 33; // 66 * 4 bits = 264 bits exact
pub const SALT_BYTES: usize = 16;

/// Steady-state payload (i >= 1): next_comm(32) + rnd(32) + nonce(8) + reveals(66*32) = 2184 B
pub const STEADY_PAYLOAD_BYTES: usize = 32 + N + 8 + (L * N);
/// First-spend payload (i == 0): steady + account_salt(16) = 2200 B
pub const FIRST_SPEND_PAYLOAD_BYTES: usize = STEADY_PAYLOAD_BYTES + SALT_BYTES;

/// Domain separation between CSM payments and Web5 DID/VC operations.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionDomain {
    PaymentTx = 0x01,
    DidUpdate = 0x02,
    VcIssue = 0x03,
    VcRevoke = 0x04,
}

/// Epoch Merkle Window parameters (16 parallel out-of-order slots per epoch).
pub const EPOCH_DEPTH: usize = 4;
pub const EPOCH_SLOTS: usize = 1 << EPOCH_DEPTH; // 16
pub const EPOCH_FULL_MASK: u64 = (1u64 << EPOCH_SLOTS) - 1; // 0xFFFF
pub const MERKLE_PATH_BYTES: usize = EPOCH_DEPTH * 32; // 128 B

/// Steady-state epoch payload (epoch >= 1):
/// epoch(8) + slot(1) + flags(1) + next_epoch_root(32) + merkle_path(128) + rnd(32) + nonce(8) + reveals(66*32) = 2322 B
pub const EPOCH_STEADY_PAYLOAD_BYTES: usize = 8 + 1 + 1 + 32 + MERKLE_PATH_BYTES + N + 8 + (L * N);
/// Epoch-0 payload (includes 16 B account salt so any of the 16 slots can land in any order): 2338 B
pub const EPOCH_GENESIS_PAYLOAD_BYTES: usize = EPOCH_STEADY_PAYLOAD_BYTES + SALT_BYTES;
