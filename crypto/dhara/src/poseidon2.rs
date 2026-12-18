use crate::field::Fp;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use std::sync::OnceLock;

pub const WIDTH: usize = 8;
pub const RATE: usize = 4;
pub const RF_HALF: usize = 4;
pub const RP: usize = 22;

pub const INTERNAL_DIAG: [u64; WIDTH] = [1, 2, 4, 8, 16, 32, 64, 128];

pub const DOMAIN_LEAF: u64 = 1;
pub const DOMAIN_ACCOUNT: u64 = 2;

pub struct Poseidon2Constants {
    pub ext_initial: [[Fp; WIDTH]; RF_HALF],
    pub internal: [Fp; RP],
    pub ext_final: [[Fp; WIDTH]; RF_HALF],
}

static CONSTANTS: OnceLock<Poseidon2Constants> = OnceLock::new();

pub fn constants() -> &'static Poseidon2Constants {
    CONSTANTS.get_or_init(|| {
        let mut h = sha3::Shake256::default();
        h.update(b"SAHYADRI_POSEIDON2_GOLDILOCKS_W8_V1");
        let mut reader = h.finalize_xof();

        let mut next_fp = || -> Fp {
            let mut buf = [0u8; 8];
            reader.read(&mut buf);
            Fp::new(u64::from_le_bytes(buf))
        };

        let mut ext_initial = [[Fp::ZERO; WIDTH]; RF_HALF];
        for r in 0..RF_HALF {
            for c in 0..WIDTH {
                ext_initial[r][c] = next_fp();
            }
        }

        let mut internal = [Fp::ZERO; RP];
        for r in 0..RP {
            internal[r] = next_fp();
        }

        let mut ext_final = [[Fp::ZERO; WIDTH]; RF_HALF];
        for r in 0..RF_HALF {
            for c in 0..WIDTH {
                ext_final[r][c] = next_fp();
            }
        }

        Poseidon2Constants {
            ext_initial,
            internal,
            ext_final,
        }
    })
}

#[inline]
pub fn sbox(x: Fp) -> Fp {
    let x2 = x.square();
    let x4 = x2.square();
    x4.mul(x2).mul(x)
}

#[inline]
fn m4(s: &mut [Fp]) {
    let t0 = s[0].add(s[1]);
    let t1 = s[2].add(s[3]);
    let t2 = s[1].add(s[1]).add(t1);
    let t3 = s[3].add(s[3]).add(t0);
    let t1_2 = t1.add(t1);
    let t1_4 = t1_2.add(t1_2);
    let t0_2 = t0.add(t0);
    let t0_4 = t0_2.add(t0_2);
    let t4 = t1_4.add(t3);
    let t5 = t0_4.add(t2);
    let t6 = t3.add(t5);
    let t7 = t2.add(t4);
    s[0] = t6;
    s[1] = t5;
    s[2] = t7;
    s[3] = t4;
}

#[inline]
pub fn external_linear_layer(state: &mut [Fp; WIDTH]) {
    m4(&mut state[0..4]);
    m4(&mut state[4..8]);
    for i in 0..4 {
        let sum = state[i].add(state[i + 4]);
        state[i] = state[i].add(sum);
        state[i + 4] = state[i + 4].add(sum);
    }
}

#[inline]
pub fn internal_linear_layer(state: &mut [Fp; WIDTH]) {
    let mut sum = Fp::ZERO;
    for &x in state.iter() {
        sum = sum.add(x);
    }
    for i in 0..WIDTH {
        state[i] = sum.add(state[i].mul(Fp::new(INTERNAL_DIAG[i])));
    }
}

pub fn permute(state: &mut [Fp; WIDTH]) {
    let rc = constants();
    external_linear_layer(state);

    for r in 0..RF_HALF {
        for i in 0..WIDTH {
            state[i] = state[i].add(rc.ext_initial[r][i]);
            state[i] = sbox(state[i]);
        }
        external_linear_layer(state);
    }

    for r in 0..RP {
        state[0] = sbox(state[0].add(rc.internal[r]));
        internal_linear_layer(state);
    }

    for r in 0..RF_HALF {
        for i in 0..WIDTH {
            state[i] = state[i].add(rc.ext_final[r][i]);
            state[i] = sbox(state[i]);
        }
        external_linear_layer(state);
    }
}

pub fn compress(left: &[Fp; 4], right: &[Fp; 4]) -> [Fp; 4] {
    let init = [
        left[0], left[1], left[2], left[3],
        right[0], right[1], right[2], right[3],
    ];
    let mut state = init;
    permute(&mut state);
    [
        state[0].add(init[0]),
        state[1].add(init[1]),
        state[2].add(init[2]),
        state[3].add(init[3]),
    ]
}

pub fn sponge_hash(domain: u64, input: &[Fp]) -> [Fp; 4] {
    let mut state = [Fp::ZERO; WIDTH];
    state[4] = Fp::new(domain);
    state[5] = Fp::new(input.len() as u64);

    if input.is_empty() {
        permute(&mut state);
    } else {
        for chunk in input.chunks(RATE) {
            for (i, &x) in chunk.iter().enumerate() {
                state[i] = state[i].add(x);
            }
            permute(&mut state);
        }
    }

    [state[0], state[1], state[2], state[3]]
}

pub fn bytes32_to_fp4(bytes: &[u8; 32]) -> [Fp; 4] {
    let mut out = [Fp::ZERO; 4];
    for i in 0..4 {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&bytes[i * 8..(i + 1) * 8]);
        out[i] = Fp::new(u64::from_le_bytes(buf));
    }
    out
}

pub fn fp4_to_bytes32(digest: &[Fp; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&digest[i].0.to_le_bytes());
    }
    out
}


pub const WIDTH_12: usize = 12;
pub const INTERNAL_DIAG_12: [u64; WIDTH_12] = [1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048];

pub struct Poseidon2Constants12 {
    pub ext_initial: [[Fp; WIDTH_12]; RF_HALF],
    pub internal: [Fp; RP],
    pub ext_final: [[Fp; WIDTH_12]; RF_HALF],
}

static CONSTANTS_12: OnceLock<Poseidon2Constants12> = OnceLock::new();

pub fn constants_w12() -> &'static Poseidon2Constants12 {
    CONSTANTS_12.get_or_init(|| {
        let mut h = sha3::Shake256::default();
        h.update(b"SAHYADRI_POSEIDON2_GOLDILOCKS_W12_V1");
        let mut reader = h.finalize_xof();

        let mut next_fp = || -> Fp {
            let mut buf = [0u8; 8];
            reader.read(&mut buf);
            Fp::new(u64::from_le_bytes(buf))
        };

        let mut ext_initial = [[Fp::ZERO; WIDTH_12]; RF_HALF];
        for r in 0..RF_HALF {
            for c in 0..WIDTH_12 {
                ext_initial[r][c] = next_fp();
            }
        }

        let mut internal = [Fp::ZERO; RP];
        for r in 0..RP {
            internal[r] = next_fp();
        }

        let mut ext_final = [[Fp::ZERO; WIDTH_12]; RF_HALF];
        for r in 0..RF_HALF {
            for c in 0..WIDTH_12 {
                ext_final[r][c] = next_fp();
            }
        }

        Poseidon2Constants12 {
            ext_initial,
            internal,
            ext_final,
        }
    })
}

#[inline]
pub fn external_linear_layer_w12(state: &mut [Fp; WIDTH_12]) {
    m4(&mut state[0..4]);
    m4(&mut state[4..8]);
    m4(&mut state[8..12]);
    for i in 0..4 {
        let sum = state[i].add(state[i + 4]).add(state[i + 8]);
        state[i] = state[i].add(sum);
        state[i + 4] = state[i + 4].add(sum);
        state[i + 8] = state[i + 8].add(sum);
    }
}

#[inline]
pub fn internal_linear_layer_w12(state: &mut [Fp; WIDTH_12]) {
    let mut sum = Fp::ZERO;
    for &x in state.iter() {
        sum = sum.add(x);
    }
    for i in 0..WIDTH_12 {
        state[i] = sum.add(state[i].mul(Fp::new(INTERNAL_DIAG_12[i])));
    }
}

pub fn permute_w12(state: &mut [Fp; WIDTH_12]) {
    let rc = constants_w12();
    external_linear_layer_w12(state);

    for r in 0..RF_HALF {
        for i in 0..WIDTH_12 {
            state[i] = state[i].add(rc.ext_initial[r][i]);
            state[i] = sbox(state[i]);
        }
        external_linear_layer_w12(state);
    }

    for r in 0..RP {
        state[0] = sbox(state[0].add(rc.internal[r]));
        internal_linear_layer_w12(state);
    }

    for r in 0..RF_HALF {
        for i in 0..WIDTH_12 {
            state[i] = state[i].add(rc.ext_final[r][i]);
            state[i] = sbox(state[i]);
        }
        external_linear_layer_w12(state);
    }
}


pub const WIDTH_24: usize = 24;
pub const INTERNAL_DIAG_24: [u64; WIDTH_24] = [
    1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536, 131072,
    262144, 524288, 1048576, 2097152, 4194304, 8388608,
];

pub struct Poseidon2ConstantsW24 {
    pub ext_initial: [[Fp; WIDTH_24]; RF_HALF],
    pub internal: [Fp; RP],
    pub ext_final: [[Fp; WIDTH_24]; RF_HALF],
}

fn splitmix64_w24(state: &mut u64) -> Fp {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    Fp::new(z)
}

pub fn constants_w24() -> &'static Poseidon2ConstantsW24 {
    static CACHE: std::sync::OnceLock<Poseidon2ConstantsW24> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| {
        let mut s = 0x5341_4859_5032_5732u64;
        let mut ext_initial = [[Fp::ZERO; WIDTH_24]; RF_HALF];
        for r in 0..RF_HALF {
            for c in 0..WIDTH_24 {
                ext_initial[r][c] = splitmix64_w24(&mut s);
            }
        }
        let mut internal = [Fp::ZERO; RP];
        for r in 0..RP {
            internal[r] = splitmix64_w24(&mut s);
        }
        let mut ext_final = [[Fp::ZERO; WIDTH_24]; RF_HALF];
        for r in 0..RF_HALF {
            for c in 0..WIDTH_24 {
                ext_final[r][c] = splitmix64_w24(&mut s);
            }
        }
        Poseidon2ConstantsW24 {
            ext_initial,
            internal,
            ext_final,
        }
    })
}

#[inline]
fn apply_m4_fp(s: &mut [Fp]) {
    let t0 = s[0].add(s[1]);
    let t1 = s[2].add(s[3]);
    let t2 = s[1].add(s[1]).add(t1);
    let t3 = s[3].add(s[3]).add(t0);
    let t4 = t1.mul(Fp::new(4)).add(t3);
    let t5 = t0.mul(Fp::new(4)).add(t2);
    let t6 = t3.add(t5);
    let t7 = t2.add(t4);
    s[0] = t6;
    s[1] = t5;
    s[2] = t7;
    s[3] = t4;
}

pub fn external_linear_layer_w24(state: &mut [Fp; WIDTH_24]) {
    for b in 0..6 {
        apply_m4_fp(&mut state[b * 4..b * 4 + 4]);
    }
    for k in 0..4 {
        let mut sum = Fp::ZERO;
        for b in 0..6 {
            sum = sum.add(state[b * 4 + k]);
        }
        for b in 0..6 {
            state[b * 4 + k] = state[b * 4 + k].add(sum);
        }
    }
}

pub fn internal_linear_layer_w24(state: &mut [Fp; WIDTH_24]) {
    let mut sum = Fp::ZERO;
    for &x in state.iter() {
        sum = sum.add(x);
    }
    for i in 0..WIDTH_24 {
        state[i] = sum.add(state[i].mul(Fp::new(INTERNAL_DIAG_24[i])));
    }
}

pub fn permute_w24(state: &mut [Fp; WIDTH_24]) {
    let rc = constants_w24();
    external_linear_layer_w24(state);
    for r in 0..RF_HALF {
        for i in 0..WIDTH_24 {
            state[i] = sbox(state[i].add(rc.ext_initial[r][i]));
        }
        external_linear_layer_w24(state);
    }
    for r in 0..RP {
        state[0] = sbox(state[0].add(rc.internal[r]));
        internal_linear_layer_w24(state);
    }
    for r in 0..RF_HALF {
        for i in 0..WIDTH_24 {
            state[i] = sbox(state[i].add(rc.ext_final[r][i]));
        }
        external_linear_layer_w24(state);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compress_deterministic_and_sensitive() {
        let a = [Fp::new(1), Fp::new(2), Fp::new(3), Fp::new(4)];
        let b = [Fp::new(5), Fp::new(6), Fp::new(7), Fp::new(8)];
        let h1 = compress(&a, &b);
        let h2 = compress(&a, &b);
        assert_eq!(h1, h2);
        assert_ne!(h1, [Fp::ZERO; 4]);

        let mut b_mod = b;
        b_mod[0] = Fp::new(6);
        assert_ne!(h1, compress(&a, &b_mod));
        assert_ne!(h1, compress(&b, &a));
    }

    #[test]
    fn test_permute_w12_deterministic_and_sensitive() {
        let mut s1 = [Fp::ZERO; WIDTH_12];
        for (i, slot) in s1.iter_mut().enumerate() {
            *slot = Fp::new((i as u64) + 1);
        }
        let mut s2 = s1;
        permute_w12(&mut s1);
        permute_w12(&mut s2);
        assert_eq!(s1, s2);
        assert_ne!(s1, [Fp::ZERO; WIDTH_12]);

        let mut s3 = [Fp::ZERO; WIDTH_12];
        for (i, slot) in s3.iter_mut().enumerate() {
            *slot = Fp::new((i as u64) + 1);
        }
        s3[11] = Fp::new(99);
        permute_w12(&mut s3);
        assert_ne!(s1, s3);
    }

    #[test]
    fn test_sponge_domain_separation() {
        let data = [Fp::new(10), Fp::new(20), Fp::new(30)];
        let h1 = sponge_hash(DOMAIN_LEAF, &data);
        let h2 = sponge_hash(DOMAIN_ACCOUNT, &data);
        assert_ne!(h1, h2);
    }
}
