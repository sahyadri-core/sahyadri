//! Serializes a `PofWitness` into a fixed-width field vector (`Vec<Fp>`)
//! suitable for CCS constraint evaluation.

use super::{AccountChange, PofShapeParams, PofWitness};
use crate::field::Fp;

/// Encodes a 32-byte digest into four little-endian `Fp` limbs.
fn hash_to_fp_limbs(h: &[u8; 32]) -> [Fp; 4] {
    let mut limbs = [Fp::ZERO; 4];
    for i in 0..4 {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&h[i * 8..i * 8 + 8]);
        limbs[i] = Fp::new(u64::from_le_bytes(buf));
    }
    limbs
}

fn encode_account_change(change: &AccountChange, smt_depth: usize) -> Vec<Fp> {
    let mut out = Vec::with_capacity(20 + smt_depth * 4);

    out.extend_from_slice(&hash_to_fp_limbs(&change.key));

    match &change.old_leaf {
        Some(h) => {
            out.push(Fp::ONE);
            out.extend_from_slice(&hash_to_fp_limbs(h));
        }
        None => {
            out.push(Fp::ZERO);
            out.extend_from_slice(&[Fp::ZERO; 4]);
        }
    }

    match &change.new_leaf {
        Some(h) => {
            out.push(Fp::ONE);
            out.extend_from_slice(&hash_to_fp_limbs(h));
        }
        None => {
            out.push(Fp::ZERO);
            out.extend_from_slice(&[Fp::ZERO; 4]);
        }
    }

    out.push(Fp::new(change.old_balance));
    out.push(Fp::new(change.new_balance));
    out.push(Fp::new(change.old_saras_index));
    out.push(Fp::new(change.new_saras_index));
    out.push(Fp::new(change.old_saras_bitmap));
    out.push(Fp::new(change.new_saras_bitmap));

    for i in 0..smt_depth {
        let sib = change.siblings.get(i).copied().unwrap_or([0u8; 32]);
        out.extend_from_slice(&hash_to_fp_limbs(&sib));
    }

    out
}

/// Builds a fixed-length witness vector, zero-padding unused account slots
/// to match `shape.max_changes_per_step`.
pub fn build_witness_vector(witness: &PofWitness, shape: &PofShapeParams) -> Vec<Fp> {
    let per_change_width = 20 + shape.smt_depth * 4;
    let total_len = 9 + shape.max_changes_per_step * per_change_width;
    let mut z = Vec::with_capacity(total_len);

    z.extend_from_slice(&hash_to_fp_limbs(&witness.parent_root));
    z.extend_from_slice(&hash_to_fp_limbs(&witness.new_root));
    z.push(Fp::new(witness.daa_score));

    for i in 0..shape.max_changes_per_step {
        if let Some(change) = witness.changes.get(i) {
            let encoded = encode_account_change(change, shape.smt_depth);
            debug_assert_eq!(encoded.len(), per_change_width);
            z.extend(encoded);
        } else {
            z.resize(z.len() + per_change_width, Fp::ZERO);
        }
    }

    z
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_witness_vector_fixed_width() {
        let shape = PofShapeParams {
            max_changes_per_step: 4,
            smt_depth: 20,
        };

        let empty_witness = PofWitness {
            parent_root: [0u8; 32],
            new_root: [1u8; 32],
            daa_score: 100,
            changes: vec![],
        };

        let full_witness = PofWitness {
            parent_root: [0u8; 32],
            new_root: [1u8; 32],
            daa_score: 100,
            changes: (0u8..4)
                .map(|i| AccountChange {
                    key: [i; 32],
                    old_leaf: Some([i; 32]),
                    new_leaf: Some([i.wrapping_add(1); 32]),
                    siblings: vec![[2u8; 32]; 20],
                    old_balance: 1000,
                    new_balance: 900,
                    old_saras_index: 0,
                    new_saras_index: 1,
                    old_saras_bitmap: 0,
                    new_saras_bitmap: 1,
                })
                .collect(),
        };

        let z_empty = build_witness_vector(&empty_witness, &shape);
        let z_full = build_witness_vector(&full_witness, &shape);

        assert_eq!(z_empty.len(), z_full.len());
    }
}
