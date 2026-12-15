use salher::encoding::{EncodingError, PaymentBody, SignedEnvelope, UnsignedEnvelope};
use salher::hash_suite::Shake256Suite;
use salher::journal::{JournalError, JournalState, WalletJournal};
use salher::params::ActionDomain;
use salher::{keygen, MasterSecret};
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_wal_path(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("salher_{}_{}.wal", tag, nanos))
}

#[test]
fn test_canonical_sizes_and_adversarial_mutations() {
    let hasher = Shake256Suite;
    let sk = MasterSecret([0x11u8; 32]);
    let net_id = 0x53414859;
    let id = keygen(&hasher, &sk);

    let pay0 = PaymentBody {
        recipient: [0x22u8; 32],
        amount: 1_000_000,
        fee: 50,
    };
    let u0 = UnsignedEnvelope::new_payment(net_id, id.address, 0, 999_999, &pay0);
    let s0 = SignedEnvelope::authorize(&hasher, &id, &sk, u0, 50_000).unwrap();
    let raw0 = s0.to_bytes();

    // First spend: 55 B header + 4 B len + 48 B payment + 2200 B auth = 2307 B
    assert_eq!(raw0.len(), 2307);
    let parsed0 = SignedEnvelope::from_bytes(&raw0).unwrap();
    assert_eq!(parsed0, s0);

    // Adversarial bit-flip across header, body, and auth payload MUST fail
    for &byte_idx in &[
        2usize,  // net_id
        6,       // domain
        10,      // sender
        40,      // state_index
        48,      // expiry
        60,      // recipient
        92,      // amount
        100,     // fee
        110,     // salt
        130,     // next_commitment
        165,     // randomizer
        195,     // grind_nonce
        210,     // reveal[0]
        2300,    // reveal[65]
    ] {
        let mut mutated = raw0.clone();
        mutated[byte_idx] ^= 0x01;
        if let Ok(env) = SignedEnvelope::from_bytes(&mutated) {
            assert!(
                env.verify(&hasher, net_id, 0, None).is_err(),
                "mutation at byte {} unexpectedly verified!",
                byte_idx
            );
        }
    }

    // Wrong network ID MUST fail
    assert!(s0.verify(&hasher, net_id + 1, 0, None).is_err());

    // Valid verify ratchets C_0 -> C_1
    let c1 = s0.verify(&hasher, net_id, 0, None).unwrap();

    // Steady-state spend (i = 1): 55 + 4 + 48 + 2184 = 2291 B
    let u1 = UnsignedEnvelope::new_payment(net_id, id.address, 1, 999_999, &pay0);
    let s1 = SignedEnvelope::authorize(&hasher, &id, &sk, u1, 50_000).unwrap();
    let raw1 = s1.to_bytes();
    assert_eq!(raw1.len(), 2291);
    assert!(s1.verify(&hasher, net_id, 1, Some(&c1)).is_ok());

    // Trailing garbage byte MUST fail decoding
    let mut with_garbage = raw1.clone();
    with_garbage.push(0x00);
    assert_eq!(
        SignedEnvelope::from_bytes(&with_garbage),
        Err(EncodingError::TrailingBytes)
    );
}

#[test]
fn test_journal_blocks_two_time_reuse_and_handles_recovery() {
    let hasher = Shake256Suite;
    let sk = MasterSecret([0x33u8; 32]);
    let net_id = 0x53414859;
    let id = keygen(&hasher, &sk);
    let wal_path = temp_wal_path("reuse");

    let mut wal = WalletJournal::open_or_create(&wal_path, id.address).unwrap();
    assert_eq!(wal.state(), JournalState::Available);
    assert_eq!(wal.current_index(), 0);

    let tx_a = UnsignedEnvelope::new_payment(
        net_id,
        id.address,
        0,
        100_000,
        &PaymentBody {
            recipient: [0xAA; 32],
            amount: 500,
            fee: 10,
        },
    );
    let tx_b = UnsignedEnvelope::new_payment(
        net_id,
        id.address,
        0,
        100_000,
        &PaymentBody {
            recipient: [0xBB; 32],
            amount: 500,
            fee: 10,
        },
    );

    let hash_a = tx_a.body_hash(&hasher);
    let hash_b = tx_b.body_hash(&hasher);

    // Reserve index 0 for tx_a
    wal.reserve_for_signing(0, hash_a).unwrap();
    assert_eq!(wal.state(), JournalState::Reserved);

    // Deterministic retry of exact same tx_a MUST succeed
    wal.reserve_for_signing(0, hash_a).unwrap();

    // Attempting to sign different tx_b at same index 0 MUST be hard-blocked
    assert_eq!(
        wal.reserve_for_signing(0, hash_b),
        Err(JournalError::StateReuseBlocked { index: 0 })
    );

    // Simulate crash & reopen from disk: reservation MUST survive
    drop(wal);
    let mut wal = WalletJournal::open_or_create(&wal_path, id.address).unwrap();
    assert_eq!(wal.state(), JournalState::Reserved);
    assert_eq!(
        wal.reserve_for_signing(0, hash_b),
        Err(JournalError::StateReuseBlocked { index: 0 })
    );

    // Broadcast, confirm, and verify index advances to 1
    let signed_a = SignedEnvelope::authorize(&hasher, &id, &sk, tx_a, 50_000).unwrap();
    let c1 = signed_a.verify(&hasher, net_id, 0, None).unwrap();
    wal.mark_broadcast(0, hash_a).unwrap();
    wal.mark_confirmed(0).unwrap();
    assert_eq!(wal.current_index(), 1);
    assert_eq!(wal.state(), JournalState::Available);

    // Shamir restore simulation: starts in RecoveryRequired, reconciles with chain at index 1
    let rec_path = temp_wal_path("shamir");
    let mut rec_wal = WalletJournal::init_for_recovery(&rec_path, id.address).unwrap();
    assert_eq!(
        rec_wal.reserve_for_signing(0, hash_a),
        Err(JournalError::RecoveryRequired)
    );
    rec_wal
        .reconcile_with_chain(&hasher, &id, &sk, 1, Some(&c1))
        .unwrap();
    assert_eq!(rec_wal.state(), JournalState::Available);
    assert_eq!(rec_wal.current_index(), 1);

    // Web5 DID update on index 1 succeeds cleanly
    let did_op = UnsignedEnvelope::new_web5_op(
        net_id,
        ActionDomain::DidUpdate,
        id.address,
        1,
        200_000,
        b"did:sahyadri:doc:v2".to_vec(),
    );
    let did_hash = did_op.body_hash(&hasher);
    rec_wal.reserve_for_signing(1, did_hash).unwrap();
    let signed_did = SignedEnvelope::authorize(&hasher, &id, &sk, did_op, 50_000).unwrap();
    assert!(signed_did.verify(&hasher, net_id, 1, Some(&c1)).is_ok());

    let _ = std::fs::remove_file(wal_path);
    let _ = std::fs::remove_file(rec_path);
}
