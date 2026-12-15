use criterion::{black_box, criterion_group, criterion_main, Criterion};
use salher::{
    authorize,
    hash_suite::Shake256Suite,
    keygen,
    params::ActionDomain,
    verify, MasterSecret,
};

fn bench_salher_w16(c: &mut Criterion) {
    let hasher = Shake256Suite;
    let sk = MasterSecret([0x77u8; 32]);
    let net_id = 0x53414859;
    let id = keygen(&hasher, &sk);

    let tx0 = b"sahyadri:init:tx0";
    let (p0, _) = authorize(&hasher, &id, &sk, net_id, ActionDomain::PaymentTx, 0, tx0, 50_000).unwrap();
    let c1 = verify(&hasher, net_id, ActionDomain::PaymentTx, &id.address, 0, None, 0, tx0, &p0).unwrap();

    let tx1 = b"sahyadri:transfer:canonical_110_byte_tx_body_0000000000000000000000000000000000000000000000000000000000000000";
    let (p1, _) = authorize(&hasher, &id, &sk, net_id, ActionDomain::PaymentTx, 1, tx1, 50_000).unwrap();

    c.bench_function("salher_256_w16_verify_495h", |b| {
        b.iter(|| {
            verify(
                &hasher,
                net_id,
                ActionDomain::PaymentTx,
                black_box(&id.address),
                1,
                Some(black_box(&c1)),
                1,
                black_box(tx1),
                black_box(&p1),
            )
            .unwrap()
        })
    });

    c.bench_function("salher_256_w16_sign", |b| {
        b.iter(|| {
            authorize(
                &hasher,
                &id,
                &sk,
                net_id,
                ActionDomain::PaymentTx,
                1,
                black_box(tx1),
                50_000,
            )
            .unwrap()
        })
    });
}

criterion_group!(benches, bench_salher_w16);
criterion_main!(benches);
