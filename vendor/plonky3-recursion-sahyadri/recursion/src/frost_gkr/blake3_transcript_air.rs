//! Blake3TranscriptAir - Phase T1.4b.2b.2b.2 (boundary binding).
//!
//! # Scope (this file)
//! - Delegate Blake3BinaryAir::default().eval(b) [T1.4b.2b.2b.1]
//! - Row 0 binding (is_first_row constrained):
//!   - chaining_value = Blake3 IV (8 u32 = 256 bits)
//!   - counter_low = 0, counter_high = 0 (64 bits)
//!   - block_len = 42 (ROUND_POLY || h0 || h_inf)
//!   - flags = 0x0B (CHUNK_START | CHUNK_END | ROOT)
//!   - block bytes 0..10 = ROUND_POLY constant
//!   - block bytes 42..64 = zero padding
//! - is_last booleanity
//! - Bus Pull (h0, h_inf, alpha) on SC_ROUND last row
//!
//! # Deferred (T1.4b.2b.2b.2b/c, next sessions)
//! - Block bytes 10..42 = h0_bytes || h_inf_bytes (needs byte decomposition
//!   of h0/h_inf field elements into 16-bit constraint each)
//! - Alpha extraction from Blake3 output = IV XOR final_state[8..16]
//! - Assert alpha == COL_ALPHA
//!
//! # Soundness
//! Blake3 compression IS structurally verified on correct IV + ROUND_POLY.
//! Alpha is still unconstrained witness — Fiat-Shamir binding completes
//! when byte decomposition + output extraction are added.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_binary_field::BinaryField128;
use p3_blake3_air::Blake3BinaryAir;
use p3_bus::{BusActivation, BusDirection, BusInteractionBuilder};
use p3_field::PrimeCharacteristicRing;

use super::sumcheck_verifier_air::SC_ROUND;

// ============================================================================
// Blake3 trace layout (bit-sliced: 32 bits per u32 word)
// ============================================================================

pub const BLAKE3_TRACE_COLS: usize = 11536;

pub const B3_CHAINING_VALUE_OFFSET: usize = 0; // 8 words * 32 bits
pub const B3_BLOCK_OFFSET: usize = 256; // 16 words * 32 bits
pub const B3_COUNTER_LOW_OFFSET: usize = 768; // 32 bits
pub const B3_COUNTER_HIGH_OFFSET: usize = 800; // 32 bits
pub const B3_BLOCK_LEN_OFFSET: usize = 832; // 32 bits
pub const B3_FLAGS_OFFSET: usize = 864; // 32 bits

pub const COL_H0: usize = BLAKE3_TRACE_COLS;
pub const COL_H_INF: usize = BLAKE3_TRACE_COLS + 1;
pub const COL_ALPHA: usize = BLAKE3_TRACE_COLS + 2;
pub const COL_IS_LAST: usize = BLAKE3_TRACE_COLS + 3;
pub const WIDTH: usize = BLAKE3_TRACE_COLS + 4;
pub const NUM_PUBLIC: usize = 0;

// ============================================================================
// Blake3 spec constants (public, compile-time known)
// ============================================================================

const IV_U32: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

const BLOCK_LEN_CONST: u32 = 42; // 10 (ROUND_POLY) + 16 (h0) + 16 (h_inf)
const FLAGS_CONST: u32 = 0x0B; // CHUNK_START | CHUNK_END | ROOT
const ROUND_POLY_CONST: &[u8; 10] = b"round_poly";
const PADDING_START: usize = 42; // first byte of zero padding
const BLOCK_BYTES: usize = 64;

pub struct Blake3TranscriptAir;

impl<F> BaseAir<F> for Blake3TranscriptAir {
    fn width(&self) -> usize {
        WIDTH
    }
    fn num_public_values(&self) -> usize {
        NUM_PUBLIC
    }
}

/// Assert `is_first * (cur + c) == 0` for a constant bit `c` (0 or 1).
/// Forces row 0 (first row) to have value `c` at that column.
#[inline]
fn assert_first_row_bit<AB: AirBuilder<F = BinaryField128>>(
    b: &mut AB,
    is_first: AB::Expr,
    col: usize,
    bit: bool,
) {
    let c = if bit { AB::F::ONE } else { AB::F::ZERO };
    let cur: AB::Expr = b.main().current_slice()[col].into();
    b.assert_eq(is_first * (cur + c), AB::F::ZERO);
}

/// Assert `is_first * cur == 0` — forces row-0 cell to 0.
#[inline]
fn assert_first_row_zero<AB: AirBuilder<F = BinaryField128>>(
    b: &mut AB,
    is_first: AB::Expr,
    col: usize,
) {
    let cur: AB::Expr = b.main().current_slice()[col].into();
    b.assert_eq(is_first * cur, AB::F::ZERO);
}

impl<AB: AirBuilder<F = BinaryField128>> Air<AB> for Blake3TranscriptAir {
    fn eval(&self, b: &mut AB) {
        Blake3BinaryAir::default().eval(b);

        let is_first: AB::Expr = b.is_first_row().into();

        // 1. Chaining value = Blake3 IV (256 bits)
        for i in 0..8 {
            for j in 0..32 {
                let bit = (IV_U32[i] >> j) & 1 == 1;
                assert_first_row_bit(
                    b,
                    is_first.clone(),
                    B3_CHAINING_VALUE_OFFSET + i * 32 + j,
                    bit,
                );
            }
        }

        // 2. Counter = 0 (64 bits)
        for j in 0..32 {
            assert_first_row_zero(b, is_first.clone(), B3_COUNTER_LOW_OFFSET + j);
            assert_first_row_zero(b, is_first.clone(), B3_COUNTER_HIGH_OFFSET + j);
        }

        // 3. Block_len = 42 (32 bits)
        for j in 0..32 {
            let bit = (BLOCK_LEN_CONST >> j) & 1 == 1;
            assert_first_row_bit(b, is_first.clone(), B3_BLOCK_LEN_OFFSET + j, bit);
        }

        // 4. Flags = 0x0B (32 bits)
        for j in 0..32 {
            let bit = (FLAGS_CONST >> j) & 1 == 1;
            assert_first_row_bit(b, is_first.clone(), B3_FLAGS_OFFSET + j, bit);
        }

        // 5. Block bytes 0..10 = ROUND_POLY (80 bits, constant)
        for byte_idx in 0..10 {
            let byte = ROUND_POLY_CONST[byte_idx];
            for bit_in_byte in 0..8 {
                let block_bit = byte_idx * 8 + bit_in_byte;
                let word_idx = block_bit / 32;
                let bit_in_word = block_bit % 32;
                let bit = (byte >> bit_in_byte) & 1 == 1;
                assert_first_row_bit(
                    b,
                    is_first.clone(),
                    B3_BLOCK_OFFSET + word_idx * 32 + bit_in_word,
                    bit,
                );
            }
        }

        // 6. Block bytes 42..64 = zero padding (176 bits, constant 0)
        for byte_idx in PADDING_START..BLOCK_BYTES {
            for bit_in_byte in 0..8 {
                let block_bit = byte_idx * 8 + bit_in_byte;
                let word_idx = block_bit / 32;
                let bit_in_word = block_bit % 32;
                assert_first_row_zero(
                    b,
                    is_first.clone(),
                    B3_BLOCK_OFFSET + word_idx * 32 + bit_in_word,
                );
            }
        }

        // 7. is_last booleanity
        let is_last: AB::Expr = b.main().current_slice()[COL_IS_LAST].into();
        b.assert_eq(is_last.clone() * is_last.clone() + is_last, AB::F::ZERO);

        // TODO(2b.2b.2b.2b, next session):
        // - Block bytes 10..26 = h0 bytes (16 witness bytes; decompose h0 field)
        // - Block bytes 26..42 = h_inf bytes (16 witness bytes; decompose h_inf)
        // - alpha = Blake3 output bytes 0..16 = (IV XOR final_state[8..16]) bytes 0..16
        // - assert alpha == COL_ALPHA
    }
}

pub struct Blake3TranscriptBusAir;

impl<F> BaseAir<F> for Blake3TranscriptBusAir {
    fn width(&self) -> usize {
        WIDTH
    }
    fn num_public_values(&self) -> usize {
        NUM_PUBLIC
    }
}

impl<AB: AirBuilder<F = BinaryField128> + BusInteractionBuilder> Air<AB>
    for Blake3TranscriptBusAir
{
    fn eval(&self, b: &mut AB) {
        Blake3TranscriptAir.eval(b);

        let (h0, h_inf, alpha): (AB::Expr, AB::Expr, AB::Expr) = {
            let main = b.main();
            let cur = main.current_slice();
            (
                AB::Expr::from(cur[COL_H0]),
                AB::Expr::from(cur[COL_H_INF]),
                AB::Expr::from(cur[COL_ALPHA]),
            )
        };

        let active = b.is_last_row();
        b.push_bus_interaction(
            SC_ROUND,
            BusDirection::Pull,
            [h0, h_inf, alpha],
            BusActivation::Boolean(active),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_air::check_constraints;
    use p3_blake3_air::{Blake3CompressionInput, generate_binary_trace_rows};
    use p3_matrix::Matrix;
    use p3_matrix::dense::RowMajorMatrix;

    type F = BinaryField128;

    const CHUNK_START: u32 = 1;
    const CHUNK_END: u32 = 2;
    const ROOT_FLAG: u32 = 8;

    fn build_valid_compression_input() -> Blake3CompressionInput {
        let mut block = [0u32; 16];
        // ROUND_POLY bytes 0..10
        for i in 0..10 {
            let word_idx = i / 4;
            let byte_in_word = i % 4;
            block[word_idx] |= (ROUND_POLY_CONST[i] as u32) << (byte_in_word * 8);
        }
        // Bytes 10..42: h0/h_inf slots — set to 0 for now (T1.4b.2b.2b.2b will bind)
        // Bytes 42..64: padding zeros (already 0)

        Blake3CompressionInput {
            chaining_value: IV_U32,
            block,
            counter: 0,
            block_len: BLOCK_LEN_CONST,
            flags: CHUNK_START | CHUNK_END | ROOT_FLAG,
        }
    }

    fn build_trace_with_extras() -> RowMajorMatrix<F> {
        let input = build_valid_compression_input();
        let blake3 = generate_binary_trace_rows::<F>(vec![input], 0);
        let num_rows = blake3.height();
        let blake3_width = blake3.width();
        assert_eq!(
            blake3_width, BLAKE3_TRACE_COLS,
            "Blake3 trace width must be exactly BLAKE3_TRACE_COLS"
        );

        let mut values = vec![F::ZERO; num_rows * WIDTH];
        for r in 0..num_rows {
            for c in 0..blake3_width {
                values[r * WIDTH + c] = blake3.values[r * blake3_width + c];
            }
            if r == num_rows - 1 {
                values[r * WIDTH + COL_IS_LAST] = F::ONE;
            }
        }
        RowMajorMatrix::new(values, WIDTH)
    }

    fn expect_reject<F2: FnOnce()>(f: F2, msg: &str) {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        assert!(r.is_err(), "{}", msg);
    }

    #[test]
    fn layout_constants() {
        assert_eq!(BLAKE3_TRACE_COLS, 11536);
        assert_eq!(B3_CHAINING_VALUE_OFFSET, 0);
        assert_eq!(B3_BLOCK_OFFSET, 256);
        assert_eq!(B3_COUNTER_LOW_OFFSET, 768);
        assert_eq!(B3_COUNTER_HIGH_OFFSET, 800);
        assert_eq!(B3_BLOCK_LEN_OFFSET, 832);
        assert_eq!(B3_FLAGS_OFFSET, 864);
        assert_eq!(COL_H0, 11536);
        assert_eq!(COL_IS_LAST, 11539);
        assert_eq!(WIDTH, 11540);
    }

    #[test]
    fn spec_constants() {
        assert_eq!(ROUND_POLY_CONST.len(), 10);
        assert_eq!(BLOCK_LEN_CONST, 42);
        assert_eq!(FLAGS_CONST, 0x0B);
        assert_eq!(PADDING_START, 42);
        // Sanity: ROUND_POLY = "round_poly"
        assert_eq!(ROUND_POLY_CONST[0], b'r');
        assert_eq!(ROUND_POLY_CONST[9], b'y');
    }

    #[test]
    fn valid_compression_with_binding_passes() {
        let trace = build_trace_with_extras();
        check_constraints(&Blake3TranscriptAir, &trace, &vec![]);
    }

    #[test]
    fn tampered_iv_bit_rejected() {
        let mut trace = build_trace_with_extras();
        // IV_U32[0] bit 0: 0x6A09E667 & 1 = 1. Flip to 0.
        trace.values[0 * WIDTH + B3_CHAINING_VALUE_OFFSET + 0] = F::ZERO;
        expect_reject(
            || check_constraints(&Blake3TranscriptAir, &trace, &vec![]),
            "tampered IV bit must be rejected",
        );
    }

    #[test]
    fn tampered_padding_rejected() {
        let mut trace = build_trace_with_extras();
        // Padding starts at byte 42. Set bit 0 of byte 42 to 1.
        let block_bit = 42 * 8;
        let word_idx = block_bit / 32;
        let bit_in_word = block_bit % 32;
        trace.values[0 * WIDTH + B3_BLOCK_OFFSET + word_idx * 32 + bit_in_word] = F::ONE;
        expect_reject(
            || check_constraints(&Blake3TranscriptAir, &trace, &vec![]),
            "tampered padding must be rejected",
        );
    }

    #[test]
    fn tampered_flags_rejected() {
        let mut trace = build_trace_with_extras();
        // FLAGS = 0x0B. Bit 0 should be 1. Flip to 0.
        trace.values[0 * WIDTH + B3_FLAGS_OFFSET + 0] = F::ZERO;
        expect_reject(
            || check_constraints(&Blake3TranscriptAir, &trace, &vec![]),
            "tampered flags bit must be rejected",
        );
    }

    #[test]
    fn air_type_checks() {
        let air = Blake3TranscriptAir;
        assert_eq!(BaseAir::<F>::width(&air), WIDTH);
        assert_eq!(BaseAir::<F>::num_public_values(&air), 0);
    }

    #[test]
    fn bus_wrapper_constructible() {
        let _ = Blake3TranscriptBusAir;
    }
}

// ============================================================================
// S8 Phase 2: Blake3TranscriptAirWithBits
// ============================================================================
//
// Extends Blake3TranscriptAir with 256 extra columns:
//   - 128 bits for h0 (field element)
//   - 128 bits for h_inf (field element)
//
// # New constraints (gated by is_first row)
// - C_A: h0_bits booleanity
// - C_B: h_inf_bits booleanity
// - C_C: block bits 10..26 == h0_bits (byte-for-byte binding)
// - C_D: block bits 26..42 == h_inf_bits
// - C_E: sum(h0_bits[i] * X_i) == COL_H0  [bit reconstruction]
// - C_F: sum(h_inf_bits[i] * X_i) == COL_H_INF
//
// This closes the FSI gap: previously COL_H0/COL_H_INF were witness
// (bus-pulled from SC). Now they are bound to the actual h0/h_inf bytes
// used inside the Blake3 compression, forcing the transcript output
// (alpha) to depend on the true h0/h_inf values.
//
// Combined with the Blake3 output → alpha extraction (Phase 3, next session),
// this gives full Fiat-Shamir soundness: alpha == Blake3(commitment || h0 || h_inf).
//
// # Column layout (extends base)
// - 0..11536      : Blake3 bit-sliced trace
// - 11536         : COL_H0 (field)
// - 11537         : COL_H_INF (field)
// - 11538         : COL_ALPHA (witness, Phase 3 will constrain)
// - 11539         : COL_IS_LAST
// - 11540..11668  : h0 bits[0..128]     [NEW]
// - 11668..11796  : h_inf bits[0..128]  [NEW]

pub const COL_H0_BITS_BASE: usize = WIDTH; // 11540
pub const COL_HINF_BITS_BASE: usize = WIDTH + 128; // 11668
pub const WIDTH_WITH_BITS: usize = WIDTH + 256; // 11796

pub struct Blake3TranscriptAirWithBits;

impl<F> BaseAir<F> for Blake3TranscriptAirWithBits {
    fn width(&self) -> usize {
        WIDTH_WITH_BITS
    }
    fn num_public_values(&self) -> usize {
        NUM_PUBLIC
    }
}

impl<AB: AirBuilder<F = BinaryField128>> Air<AB> for Blake3TranscriptAirWithBits {
    fn eval(&self, b: &mut AB) {
        // Delegate to base AIR (Blake3 compression + IV + counter + flags + padding + bus Pull)
        Blake3TranscriptAir.eval(b);

        let is_first: AB::Expr = b.is_first_row().into();
        let zero = AB::F::ZERO;

        // Extract all values in one borrow scope
        let (h0, h_inf, h0_bits, h_inf_bits, block_h0_bits, block_hinf_bits) = {
            let main = b.main();
            let cur = main.current_slice();
            let h0: AB::Expr = cur[COL_H0].into();
            let h_inf: AB::Expr = cur[COL_H_INF].into();
            let h0_bits: Vec<AB::Expr> =
                (0..128).map(|i| cur[COL_H0_BITS_BASE + i].into()).collect();
            let h_inf_bits: Vec<AB::Expr> = (0..128)
                .map(|i| cur[COL_HINF_BITS_BASE + i].into())
                .collect();
            // Block bits 10..26 = block bit positions 80..208
            let block_h0_bits: Vec<AB::Expr> = (0..128)
                .map(|i| cur[B3_BLOCK_OFFSET + 80 + i].into())
                .collect();
            // Block bits 26..42 = block bit positions 208..336
            let block_hinf_bits: Vec<AB::Expr> = (0..128)
                .map(|i| cur[B3_BLOCK_OFFSET + 208 + i].into())
                .collect();
            (
                h0,
                h_inf,
                h0_bits,
                h_inf_bits,
                block_h0_bits,
                block_hinf_bits,
            )
        };

        // C_A: h0_bits booleanity
        for i in 0..128 {
            let bit = &h0_bits[i];
            b.assert_eq(
                is_first.clone() * (bit.clone() * bit.clone() + bit.clone()),
                zero,
            );
        }

        // C_B: h_inf_bits booleanity
        for i in 0..128 {
            let bit = &h_inf_bits[i];
            b.assert_eq(
                is_first.clone() * (bit.clone() * bit.clone() + bit.clone()),
                zero,
            );
        }

        // C_C: block bits 10..26 == h0_bits (byte-aligned binding)
        for i in 0..128 {
            b.assert_eq(
                is_first.clone() * (block_h0_bits[i].clone() + h0_bits[i].clone()),
                zero,
            );
        }

        // C_D: block bits 26..42 == h_inf_bits
        for i in 0..128 {
            b.assert_eq(
                is_first.clone() * (block_hinf_bits[i].clone() + h_inf_bits[i].clone()),
                zero,
            );
        }

        // C_E: sum(h0_bits[i] * X_i) == COL_H0  (bit pattern reconstruction)
        let mut recon_h0: AB::Expr = zero.into();
        for i in 0..128 {
            let x_i_f: AB::F = AB::F::from_le_bytes((1u128 << i).to_le_bytes());
            let x_i: AB::Expr = x_i_f.into();
            recon_h0 = recon_h0 + h0_bits[i].clone() * x_i;
        }
        b.assert_eq(is_first.clone() * (recon_h0 + h0), zero);

        // C_F: sum(h_inf_bits[i] * X_i) == COL_H_INF
        let mut recon_hinf: AB::Expr = zero.into();
        for i in 0..128 {
            let x_i_f: AB::F = AB::F::from_le_bytes((1u128 << i).to_le_bytes());
            let x_i: AB::Expr = x_i_f.into();
            recon_hinf = recon_hinf + h_inf_bits[i].clone() * x_i;
        }
        b.assert_eq(is_first.clone() * (recon_hinf + h_inf), zero);
    }
}

#[cfg(test)]
mod tests_with_bits {
    use super::*;

    type F = BinaryField128;

    #[test]
    fn layout_with_bits_constants() {
        assert_eq!(COL_H0_BITS_BASE, WIDTH);
        assert_eq!(COL_HINF_BITS_BASE, WIDTH + 128);
        assert_eq!(WIDTH_WITH_BITS, WIDTH + 256);
    }

    #[test]
    fn width_and_public_match_base() {
        let air = Blake3TranscriptAirWithBits;
        assert_eq!(
            <Blake3TranscriptAirWithBits as BaseAir<F>>::width(&air),
            WIDTH_WITH_BITS
        );
        assert_eq!(
            <Blake3TranscriptAirWithBits as BaseAir<F>>::num_public_values(&air),
            NUM_PUBLIC
        );
        assert_eq!(WIDTH_WITH_BITS, 11796);
    }

    #[test]
    fn bit_columns_are_contiguous() {
        // h0_bits occupy [COL_H0_BITS_BASE, COL_H0_BITS_BASE + 128)
        // h_inf_bits occupy [COL_HINF_BITS_BASE, COL_HINF_BITS_BASE + 128)
        assert_eq!(COL_H0_BITS_BASE + 128, COL_HINF_BITS_BASE);
        assert_eq!(COL_HINF_BITS_BASE + 128, WIDTH_WITH_BITS);
    }

    #[test]
    fn reconstruction_constants_are_powers_of_two() {
        // Sanity: X_i = 2^i as field element
        for i in [0u32, 1, 7, 63, 127].iter() {
            let x = BinaryField128::from_le_bytes((1u128 << i).to_le_bytes());
            // Verify byte pattern: only byte i/8 has bit i%8 set
            let bytes: [u8; 16] = unsafe { core::mem::transmute_copy(&x) };
            let byte_idx = (*i as usize) / 8;
            let bit_in_byte = (*i as usize) % 8;
            assert_eq!(bytes[byte_idx], 1u8 << bit_in_byte);
        }
    }
}

// ═══════════════════════════════════════════════════════════════════
// S8 Phase 3: Full valid-trace test with real Blake3 compression
// ═══════════════════════════════════════════════════════════════════
//
// Proves C_A..C_F pass with REAL Blake3 data:
// - h0, h_inf are chosen field elements
// - Their 16-byte arrays are embedded in Blake3 block bytes 10..26 / 26..42
// - Blake3 compression runs on these bytes
// - h0_bits/h_inf_bits reconstruct to COL_H0/COL_H_INF
// - check_constraints validates all 6 constraint families

#[cfg(test)]
mod tests_phase3_full {
    use super::*;
    use p3_air::check_constraints;
    use p3_blake3_air::{Blake3CompressionInput, generate_binary_trace_rows};
    use p3_field::PrimeCharacteristicRing;
    use p3_matrix::Matrix;
    use p3_matrix::dense::RowMajorMatrix;

    type F = BinaryField128;

    /// Build a full WIDTH_WITH_BITS trace from a real Blake3 compression.
    fn build_full_trace(h0: F, h_inf: F, alpha: F) -> RowMajorMatrix<F> {
        let h0_bytes: [u8; 16] = unsafe { core::mem::transmute_copy(&h0) };
        let h_inf_bytes: [u8; 16] = unsafe { core::mem::transmute_copy(&h_inf) };
        let h0_u128: u128 = unsafe { core::mem::transmute_copy(&h0) };
        let hinf_u128: u128 = unsafe { core::mem::transmute_copy(&h_inf) };

        // Pack [u32; 16] block:
        //   [0..10)   ROUND_POLY
        //   [10..26)  h0_bytes
        //   [26..42)  h_inf_bytes
        //   [42..64)  zero padding
        let mut block = [0u32; 16];
        for i in 0..10 {
            let word = i / 4;
            let b_in = i % 4;
            block[word] |= (ROUND_POLY_CONST[i] as u32) << (b_in * 8);
        }
        for i in 0..16 {
            let byte_pos = 10 + i;
            let word = byte_pos / 4;
            let b_in = byte_pos % 4;
            block[word] |= (h0_bytes[i] as u32) << (b_in * 8);
        }
        for i in 0..16 {
            let byte_pos = 26 + i;
            let word = byte_pos / 4;
            let b_in = byte_pos % 4;
            block[word] |= (h_inf_bytes[i] as u32) << (b_in * 8);
        }

        let input = Blake3CompressionInput {
            chaining_value: IV_U32,
            block,
            counter: 0,
            block_len: BLOCK_LEN_CONST,
            flags: FLAGS_CONST,
        };

        let base = generate_binary_trace_rows::<F>(vec![input], 0);
        let num_rows = base.height();
        let b3_width = base.width();
        assert_eq!(b3_width, BLAKE3_TRACE_COLS);

        let mut values = vec![F::ZERO; num_rows * WIDTH_WITH_BITS];
        for r in 0..num_rows {
            for c in 0..b3_width {
                values[r * WIDTH_WITH_BITS + c] = base.values[r * b3_width + c];
            }
            if r == 0 {
                values[r * WIDTH_WITH_BITS + COL_H0] = h0;
                values[r * WIDTH_WITH_BITS + COL_H_INF] = h_inf;
                values[r * WIDTH_WITH_BITS + COL_ALPHA] = alpha;
                for i in 0..128 {
                    if (h0_u128 >> i) & 1 == 1 {
                        values[r * WIDTH_WITH_BITS + COL_H0_BITS_BASE + i] = F::ONE;
                    }
                    if (hinf_u128 >> i) & 1 == 1 {
                        values[r * WIDTH_WITH_BITS + COL_HINF_BITS_BASE + i] = F::ONE;
                    }
                }
            }
            if r == num_rows - 1 {
                values[r * WIDTH_WITH_BITS + COL_IS_LAST] = F::ONE;
            }
        }
        RowMajorMatrix::new(values, WIDTH_WITH_BITS)
    }

    fn test_h0() -> F {
        F::from_le_bytes(0x0123456789ABCDEF_FEDCBA9876543210u128.to_le_bytes())
    }
    fn test_hinf() -> F {
        F::from_le_bytes(0xFEDCBA9876543210_0123456789ABCDEFu128.to_le_bytes())
    }
    fn test_alpha() -> F {
        F::from_le_bytes(0xDEADBEEF_CAFEBABE_12345678_9ABCDEF0u128.to_le_bytes())
    }

    fn expect_reject<F2: FnOnce()>(f: F2, msg: &str) {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        assert!(r.is_err(), "{}", msg);
    }

    #[test]
    fn full_valid_trace_passes() {
        let trace = build_full_trace(test_h0(), test_hinf(), test_alpha());
        check_constraints(&Blake3TranscriptAirWithBits, &trace, &[]);
        println!("PASS: full valid trace (real Blake3 + bits)");
    }

    #[test]
    fn tampered_h0_bits_rejected() {
        let mut trace = build_full_trace(test_h0(), test_hinf(), test_alpha());
        // Flip one h0 bit on row 0
        let idx = COL_H0_BITS_BASE + 0;
        trace.values[idx] = if trace.values[idx] == F::ONE {
            F::ZERO
        } else {
            F::ONE
        };
        expect_reject(
            || check_constraints(&Blake3TranscriptAirWithBits, &trace, &[]),
            "tampered h0_bits must fail C_C/C_E",
        );
        println!("PASS: tampered h0_bits rejected");
    }

    #[test]
    fn tampered_hinf_bits_rejected() {
        let mut trace = build_full_trace(test_h0(), test_hinf(), test_alpha());
        let idx = COL_HINF_BITS_BASE + 5;
        trace.values[idx] = if trace.values[idx] == F::ONE {
            F::ZERO
        } else {
            F::ONE
        };
        expect_reject(
            || check_constraints(&Blake3TranscriptAirWithBits, &trace, &[]),
            "tampered h_inf_bits must fail C_D/C_F",
        );
        println!("PASS: tampered h_inf_bits rejected");
    }

    #[test]
    fn tampered_col_h0_rejected() {
        let mut trace = build_full_trace(test_h0(), test_hinf(), test_alpha());
        trace.values[COL_H0] = trace.values[COL_H0] + F::ONE;
        expect_reject(
            || check_constraints(&Blake3TranscriptAirWithBits, &trace, &[]),
            "tampered COL_H0 must fail C_E",
        );
        println!("PASS: tampered COL_H0 rejected");
    }

    #[test]
    fn tampered_col_hinf_rejected() {
        let mut trace = build_full_trace(test_h0(), test_hinf(), test_alpha());
        trace.values[COL_H_INF] = trace.values[COL_H_INF] + F::ONE;
        expect_reject(
            || check_constraints(&Blake3TranscriptAirWithBits, &trace, &[]),
            "tampered COL_H_INF must fail C_F",
        );
        println!("PASS: tampered COL_H_INF rejected");
    }
}

// ═══════════════════════════════════════════════════════════════════
// S8 Phase 4: Blake3TranscriptAirWithAlpha
// ═══════════════════════════════════════════════════════════════════
//
// Constrains 128 new alpha_bits columns to equal Blake3 compression output.
// alpha = first 16 bytes = output[0..4] as u32 LE
// output[i] = v[i] ^ v[i+8]  for i < 8
//   v[i]   = final a[i] = d1 ^ (d2 <<< 8)  from LAST_G_FOR_A[i]
//   v[8+i] = final c[i] = b1 ^ (b2 <<< 7)  from LAST_G_FOR_C[i]
//
// LAST_G_FOR_A / LAST_G_FOR_C derived from G_SCHEDULE (see comment above)
// G-cols offset within B3 trace (see Blake3BinaryGCols field order):
//   add1_carries[31], d1[32], b1[32], add2_carries[31], d2[32], b2[32]

pub const COL_ALPHA_BITS_BASE: usize = WIDTH_WITH_BITS;
pub const WIDTH_WITH_ALPHA: usize = WIDTH_WITH_BITS + 128;

const LAST_G_FOR_A: [usize; 4] = [4, 5, 6, 7];
const LAST_G_FOR_C: [usize; 4] = [6, 7, 4, 5];

const G_D1_OFFSET: usize = 31;
const G_B1_OFFSET: usize = 63;
const G_D2_OFFSET: usize = 126;
const G_B2_OFFSET: usize = 158;
const G_SIZE: usize = 190;
const B3_NUM_ROUNDS_LOCAL: usize = 7;
const B3_G_PER_ROUND_LOCAL: usize = 8;
const B3_ROUNDS_START: usize = B3_FLAGS_OFFSET + 32;
const B3_LAST_ROUND_START: usize =
    B3_ROUNDS_START + (B3_NUM_ROUNDS_LOCAL - 1) * B3_G_PER_ROUND_LOCAL * G_SIZE;

pub struct Blake3TranscriptAirWithAlpha;

impl<F> BaseAir<F> for Blake3TranscriptAirWithAlpha {
    fn width(&self) -> usize {
        WIDTH_WITH_ALPHA
    }
    fn num_public_values(&self) -> usize {
        NUM_PUBLIC
    }
}

impl<AB: AirBuilder<F = BinaryField128>> Air<AB> for Blake3TranscriptAirWithAlpha {
    fn eval(&self, b: &mut AB) {
        Blake3TranscriptAirWithBits.eval(b);

        let is_first: AB::Expr = b.is_first_row().into();
        let zero = AB::F::ZERO;

        let (alpha_bits, g_d1, g_b1, g_d2, g_b2, alpha_field) = {
            let main = b.main();
            let cur = main.current_slice();
            let alpha_bits: Vec<AB::Expr> = (0..128)
                .map(|i| cur[COL_ALPHA_BITS_BASE + i].into())
                .collect();
            let alpha_field: AB::Expr = cur[COL_ALPHA].into();
            let zero_expr: AB::Expr = AB::F::ZERO.into();
            let mut g_d1 = vec![vec![zero_expr.clone(); 32]; 8];
            let mut g_b1 = vec![vec![zero_expr.clone(); 32]; 8];
            let mut g_d2 = vec![vec![zero_expr.clone(); 32]; 8];
            let mut g_b2 = vec![vec![zero_expr.clone(); 32]; 8];
            for g in 0..8 {
                let g_base = B3_LAST_ROUND_START + g * G_SIZE;
                for bit in 0..32 {
                    g_d1[g][bit] = cur[g_base + G_D1_OFFSET + bit].into();
                    g_b1[g][bit] = cur[g_base + G_B1_OFFSET + bit].into();
                    g_d2[g][bit] = cur[g_base + G_D2_OFFSET + bit].into();
                    g_b2[g][bit] = cur[g_base + G_B2_OFFSET + bit].into();
                }
            }
            (alpha_bits, g_d1, g_b1, g_d2, g_b2, alpha_field)
        };

        // C_G: alpha_bits[32*i + b] == (d1 ^ (d2 <<< 8))[b] ^ (b1 ^ (b2 <<< 7))[b]
        for i in 0..4 {
            let g_a = LAST_G_FOR_A[i];
            let g_c = LAST_G_FOR_C[i];
            for bit in 0..32 {
                let va_bit = g_d1[g_a][bit].clone() + g_d2[g_a][(bit + 24) % 32].clone();
                let vc_bit = g_b1[g_c][bit].clone() + g_b2[g_c][(bit + 25) % 32].clone();
                let expected = va_bit + vc_bit;
                let alpha_bit = &alpha_bits[32 * i + bit];
                b.assert_eq(is_first.clone() * (alpha_bit.clone() + expected), zero);
            }
        }

        // C_J: alpha field == sum(alpha_bits[j] * X_j)
        let mut recon: AB::Expr = zero.into();
        for j in 0..128 {
            let x_j_f: AB::F = AB::F::from_le_bytes((1u128 << j).to_le_bytes());
            let x_j: AB::Expr = x_j_f.into();
            recon = recon + alpha_bits[j].clone() * x_j;
        }
        b.assert_eq(is_first * (recon + alpha_field), zero);
    }
}

#[cfg(test)]
mod tests_phase4_alpha {
    use super::*;
    use core::borrow::Borrow;
    use p3_air::check_constraints;
    use p3_blake3_air::{Blake3BinaryCols, NUM_BLAKE3_BINARY_COLS};
    use p3_blake3_air::{Blake3CompressionInput, generate_binary_trace_rows};
    use p3_field::PrimeCharacteristicRing;
    use p3_matrix::Matrix;
    use p3_matrix::dense::RowMajorMatrix;

    type F = BinaryField128;

    fn build_phase4_trace(h0: F, h_inf: F) -> RowMajorMatrix<F> {
        let h0_bytes: [u8; 16] = unsafe { core::mem::transmute_copy(&h0) };
        let h_inf_bytes: [u8; 16] = unsafe { core::mem::transmute_copy(&h_inf) };
        let h0_u128: u128 = unsafe { core::mem::transmute_copy(&h0) };
        let hinf_u128: u128 = unsafe { core::mem::transmute_copy(&h_inf) };

        let mut block = [0u32; 16];
        for i in 0..10 {
            block[i / 4] |= (ROUND_POLY_CONST[i] as u32) << ((i % 4) * 8);
        }
        for i in 0..16 {
            let p = 10 + i;
            block[p / 4] |= (h0_bytes[i] as u32) << ((p % 4) * 8);
        }
        for i in 0..16 {
            let p = 26 + i;
            block[p / 4] |= (h_inf_bytes[i] as u32) << ((p % 4) * 8);
        }

        let input = Blake3CompressionInput {
            chaining_value: IV_U32,
            block,
            counter: 0,
            block_len: BLOCK_LEN_CONST,
            flags: FLAGS_CONST,
        };

        let base = generate_binary_trace_rows::<F>(vec![input], 0);
        let num_rows = base.height();

        // Extract reference alpha from compression_output() on row 0
        let cols_slice = &base.values[0..NUM_BLAKE3_BINARY_COLS];
        let cols: &Blake3BinaryCols<F> = cols_slice.borrow();
        let output = cols.compression_output();
        let mut alpha_u128: u128 = 0;
        for i in 0..4 {
            alpha_u128 |= (output[i] as u128) << (32 * i);
        }
        let alpha_field = F::from_le_bytes(alpha_u128.to_le_bytes());

        let mut values = vec![F::ZERO; num_rows * WIDTH_WITH_ALPHA];
        for r in 0..num_rows {
            for c in 0..BLAKE3_TRACE_COLS {
                values[r * WIDTH_WITH_ALPHA + c] = base.values[r * BLAKE3_TRACE_COLS + c];
            }
            if r == 0 {
                values[r * WIDTH_WITH_ALPHA + COL_H0] = h0;
                values[r * WIDTH_WITH_ALPHA + COL_H_INF] = h_inf;
                values[r * WIDTH_WITH_ALPHA + COL_ALPHA] = alpha_field;
                for i in 0..128 {
                    if (h0_u128 >> i) & 1 == 1 {
                        values[r * WIDTH_WITH_ALPHA + COL_H0_BITS_BASE + i] = F::ONE;
                    }
                    if (hinf_u128 >> i) & 1 == 1 {
                        values[r * WIDTH_WITH_ALPHA + COL_HINF_BITS_BASE + i] = F::ONE;
                    }
                    if (alpha_u128 >> i) & 1 == 1 {
                        values[r * WIDTH_WITH_ALPHA + COL_ALPHA_BITS_BASE + i] = F::ONE;
                    }
                }
            }
            if r == num_rows - 1 {
                values[r * WIDTH_WITH_ALPHA + COL_IS_LAST] = F::ONE;
            }
        }
        RowMajorMatrix::new(values, WIDTH_WITH_ALPHA)
    }

    fn test_h0() -> F {
        F::from_le_bytes(0x0123456789ABCDEF_FEDCBA9876543210u128.to_le_bytes())
    }
    fn test_hinf() -> F {
        F::from_le_bytes(0xFEDCBA9876543210_0123456789ABCDEFu128.to_le_bytes())
    }

    fn expect_reject<F2: FnOnce()>(f: F2, msg: &str) {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        assert!(r.is_err(), "{}", msg);
    }

    #[test]
    fn layout_phase4() {
        assert_eq!(COL_ALPHA_BITS_BASE, WIDTH_WITH_BITS);
        assert_eq!(WIDTH_WITH_ALPHA, WIDTH_WITH_BITS + 128);
    }

    #[test]
    fn full_valid_alpha_passes() {
        let trace = build_phase4_trace(test_h0(), test_hinf());
        check_constraints(&Blake3TranscriptAirWithAlpha, &trace, &[]);
        println!("PASS: alpha = Blake3 compression output");
    }

    #[test]
    fn tampered_alpha_field_rejected() {
        let mut trace = build_phase4_trace(test_h0(), test_hinf());
        trace.values[COL_ALPHA] = trace.values[COL_ALPHA] + F::ONE;
        expect_reject(
            || check_constraints(&Blake3TranscriptAirWithAlpha, &trace, &[]),
            "tampered alpha field must fail C_J",
        );
        println!("PASS: tampered alpha field rejected");
    }

    #[test]
    fn tampered_alpha_bit_rejected() {
        let mut trace = build_phase4_trace(test_h0(), test_hinf());
        let idx = COL_ALPHA_BITS_BASE + 10;
        trace.values[idx] = if trace.values[idx] == F::ONE {
            F::ZERO
        } else {
            F::ONE
        };
        expect_reject(
            || check_constraints(&Blake3TranscriptAirWithAlpha, &trace, &[]),
            "tampered alpha_bit must fail C_G or C_J",
        );
        println!("PASS: tampered alpha_bit rejected");
    }

    #[test]
    fn tampered_g_column_rejected() {
        let mut trace = build_phase4_trace(test_h0(), test_hinf());
        let g_a = LAST_G_FOR_A[0];
        let g_base = B3_LAST_ROUND_START + g_a * G_SIZE;
        let col = g_base + G_D1_OFFSET + 0;
        trace.values[col] = if trace.values[col] == F::ONE {
            F::ZERO
        } else {
            F::ONE
        };
        expect_reject(
            || check_constraints(&Blake3TranscriptAirWithAlpha, &trace, &[]),
            "tampered G-column must fail C_G",
        );
        println!("PASS: tampered G-column rejected");
    }
}
