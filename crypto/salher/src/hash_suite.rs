#[cfg(target_arch = "x86_64")]
use crate::keccak_x4;
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};
#[allow(unused_imports)]
use zeroize::Zeroize;

/// Interchangeable hash interface for SALHER.
pub trait HashSuite {
    fn xof(&self, domain_tag: &[u8], parts: &[&[u8]], out: &mut [u8]);

    /// 4-way parallel chain step evaluation (default scalar fallback).
    fn step_x4(
        &self,
        domain_tag: &[u8],
        pid: u8,
        tweak_ctx: &[u8],
        state_index: u64,
        chain_ids: &[u16; 4],
        steps: &[u16; 4],
        inputs: &[[u8; 32]; 4],
        outputs: &mut [[u8; 32]; 4],
    ) {
        let pid_b = [pid];
        let idx_b = state_index.to_le_bytes();
        for lane in 0..4 {
            self.xof(
                domain_tag,
                &[
                    &pid_b,
                    tweak_ctx,
                    &idx_b,
                    &chain_ids[lane].to_le_bytes(),
                    &steps[lane].to_le_bytes(),
                    &inputs[lane],
                ],
                &mut outputs[lane],
            );
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Shake256Suite;

impl HashSuite for Shake256Suite {
    #[inline]
    fn xof(&self, domain_tag: &[u8], parts: &[&[u8]], out: &mut [u8]) {
        let mut hasher = Shake256::default();
        hasher.update(domain_tag);
        for part in parts {
            hasher.update(part);
        }
        let mut reader = hasher.finalize_xof();
        reader.read(out);
    }

    #[inline]
    fn step_x4(
        &self,
        domain_tag: &[u8],
        pid: u8,
        tweak_ctx: &[u8],
        state_index: u64,
        chain_ids: &[u16; 4],
        steps: &[u16; 4],
        inputs: &[[u8; 32]; 4],
        outputs: &mut [[u8; 32]; 4],
    ) {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        if std::is_x86_feature_detected!("avx2") {
            let prefix_len = domain_tag.len() + 1 + tweak_ctx.len() + 8;
            let total_len = prefix_len + 2 + 2 + 32;
            debug_assert!(total_len <= 135);

            let mut tmpl = [0u8; 136];
            let mut off = 0;
            tmpl[off..off + domain_tag.len()].copy_from_slice(domain_tag);
            off += domain_tag.len();
            tmpl[off] = pid;
            off += 1;
            tmpl[off..off + tweak_ctx.len()].copy_from_slice(tweak_ctx);
            off += tweak_ctx.len();
            tmpl[off..off + 8].copy_from_slice(&state_index.to_le_bytes());

            // SHAKE256 domain & final-bit padding
            tmpl[total_len] = 0x1F;
            tmpl[135] |= 0x80;

            let mut blocks = [tmpl; 4];
            for lane in 0..4 {
                blocks[lane][prefix_len..prefix_len + 2]
                    .copy_from_slice(&chain_ids[lane].to_le_bytes());
                blocks[lane][prefix_len + 2..prefix_len + 4]
                    .copy_from_slice(&steps[lane].to_le_bytes());
                blocks[lane][prefix_len + 4..prefix_len + 36].copy_from_slice(&inputs[lane]);
            }

            unsafe {
                keccak_x4::shake256_x4_single_block(&blocks, outputs);
            }
            for b in &mut blocks {
                b.zeroize();
            }
            return;
        }

        // Fallback on non-AVX2 CPUs
        let pid_b = [pid];
        let idx_b = state_index.to_le_bytes();
        for lane in 0..4 {
            self.xof(
                domain_tag,
                &[
                    &pid_b,
                    tweak_ctx,
                    &idx_b,
                    &chain_ids[lane].to_le_bytes(),
                    &steps[lane].to_le_bytes(),
                    &inputs[lane],
                ],
                &mut outputs[lane],
            );
        }
    }
}
