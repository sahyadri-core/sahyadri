#![cfg_attr(not(target_arch = "x86_64"), allow(dead_code, unused_imports))]
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
use core::arch::x86_64::*;
use zeroize::Zeroize;

const RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! rotl64 {
    ($v:expr, $r:expr) => {
        _mm256_or_si256(_mm256_slli_epi64::<{ $r }>($v), _mm256_srli_epi64::<{ 64 - $r }>($v))
    };
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn keccak_f1600_x4(a: &mut [__m256i; 25]) {
    for &rc in &RC {
        // Theta
        let c0 = _mm256_xor_si256(_mm256_xor_si256(_mm256_xor_si256(_mm256_xor_si256(a[0], a[5]), a[10]), a[15]), a[20]);
        let c1 = _mm256_xor_si256(_mm256_xor_si256(_mm256_xor_si256(_mm256_xor_si256(a[1], a[6]), a[11]), a[16]), a[21]);
        let c2 = _mm256_xor_si256(_mm256_xor_si256(_mm256_xor_si256(_mm256_xor_si256(a[2], a[7]), a[12]), a[17]), a[22]);
        let c3 = _mm256_xor_si256(_mm256_xor_si256(_mm256_xor_si256(_mm256_xor_si256(a[3], a[8]), a[13]), a[18]), a[23]);
        let c4 = _mm256_xor_si256(_mm256_xor_si256(_mm256_xor_si256(_mm256_xor_si256(a[4], a[9]), a[14]), a[19]), a[24]);

        let d0 = _mm256_xor_si256(c4, rotl64!(c1, 1));
        let d1 = _mm256_xor_si256(c0, rotl64!(c2, 1));
        let d2 = _mm256_xor_si256(c1, rotl64!(c3, 1));
        let d3 = _mm256_xor_si256(c2, rotl64!(c4, 1));
        let d4 = _mm256_xor_si256(c3, rotl64!(c0, 1));

        for y in 0..5 {
            let r = y * 5;
            a[r] = _mm256_xor_si256(a[r], d0);
            a[r + 1] = _mm256_xor_si256(a[r + 1], d1);
            a[r + 2] = _mm256_xor_si256(a[r + 2], d2);
            a[r + 3] = _mm256_xor_si256(a[r + 3], d3);
            a[r + 4] = _mm256_xor_si256(a[r + 4], d4);
        }

        // Rho + Pi
        let mut cur = a[1];
        macro_rules! rho_pi {
            ($idx:expr, $r:expr) => {{
                let tmp = a[$idx];
                a[$idx] = rotl64!(cur, $r);
                cur = tmp;
            }};
        }
        rho_pi!(10, 1);
        rho_pi!(7, 3);
        rho_pi!(11, 6);
        rho_pi!(17, 10);
        rho_pi!(18, 15);
        rho_pi!(3, 21);
        rho_pi!(5, 28);
        rho_pi!(16, 36);
        rho_pi!(8, 45);
        rho_pi!(21, 55);
        rho_pi!(24, 2);
        rho_pi!(4, 14);
        rho_pi!(15, 27);
        rho_pi!(23, 41);
        rho_pi!(19, 56);
        rho_pi!(13, 8);
        rho_pi!(12, 25);
        rho_pi!(2, 43);
        rho_pi!(20, 62);
        rho_pi!(14, 18);
        rho_pi!(22, 39);
        rho_pi!(9, 61);
        rho_pi!(6, 20);
        a[1] = rotl64!(cur, 44);

        // Chi
        for y in 0..5 {
            let r = y * 5;
            let t0 = a[r];
            let t1 = a[r + 1];
            let t2 = a[r + 2];
            let t3 = a[r + 3];
            let t4 = a[r + 4];
            a[r] = _mm256_xor_si256(t0, _mm256_andnot_si256(t1, t2));
            a[r + 1] = _mm256_xor_si256(t1, _mm256_andnot_si256(t2, t3));
            a[r + 2] = _mm256_xor_si256(t2, _mm256_andnot_si256(t3, t4));
            a[r + 3] = _mm256_xor_si256(t3, _mm256_andnot_si256(t4, t0));
            a[r + 4] = _mm256_xor_si256(t4, _mm256_andnot_si256(t0, t1));
        }

        // Iota
        a[0] = _mm256_xor_si256(a[0], _mm256_set1_epi64x(rc as i64));
    }
}

/// 4-way parallel SHAKE256 for single-block inputs (msg_len <= 135 bytes) -> 4 x 32-byte outputs.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
pub unsafe fn shake256_x4_single_block(blocks: &[[u8; 136]; 4], outputs: &mut [[u8; 32]; 4]) {
    let mut state = [_mm256_setzero_si256(); 25];

    for lane in 0..17 {
        let off = lane * 8;
        let w0 = u64::from_le_bytes(blocks[0][off..off + 8].try_into().unwrap()) as i64;
        let w1 = u64::from_le_bytes(blocks[1][off..off + 8].try_into().unwrap()) as i64;
        let w2 = u64::from_le_bytes(blocks[2][off..off + 8].try_into().unwrap()) as i64;
        let w3 = u64::from_le_bytes(blocks[3][off..off + 8].try_into().unwrap()) as i64;
        state[lane] = _mm256_set_epi64x(w3, w2, w1, w0);
    }

    keccak_f1600_x4(&mut state);

    let mut tmp = [0u64; 4];
    for w in 0..4 {
        _mm256_storeu_si256(tmp.as_mut_ptr() as *mut __m256i, state[w]);
        for i in 0..4 {
            outputs[i][w * 8..(w + 1) * 8].copy_from_slice(&tmp[i].to_le_bytes());
        }
    }

    tmp.zeroize();
    let zero = _mm256_setzero_si256();
    for s in &mut state {
        core::ptr::write_volatile(s, zero);
    }
}
