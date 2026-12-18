use crate::field::Fp;

#[derive(Clone, Debug)]
pub struct SparseMatrix {
    pub rows: usize,
    pub cols: usize,
    pub row_ptr: Vec<usize>,
    pub col_idx: Vec<usize>,
    pub vals: Vec<Fp>,
}

impl SparseMatrix {
    pub fn from_triplets(rows: usize, cols: usize, triplets: &[(usize, usize, Fp)]) -> Self {
        let mut sorted: Vec<(usize, usize, Fp)> = triplets
            .iter()
            .copied()
            .filter(|&(_, _, v)| v != Fp::ZERO)
            .collect();
        sorted.sort_unstable_by_key(|&(r, c, _)| (r, c));

        let mut row_ptr = vec![0usize; rows + 1];
        let mut col_idx = Vec::with_capacity(sorted.len());
        let mut vals = Vec::with_capacity(sorted.len());

        let mut i = 0;
        while i < sorted.len() {
            let (r, c, mut v) = sorted[i];
            debug_assert!(r < rows && c < cols);
            i += 1;
            while i < sorted.len() && sorted[i].0 == r && sorted[i].1 == c {
                v = v.add(sorted[i].2);
                i += 1;
            }
            if v != Fp::ZERO {
                row_ptr[r + 1] += 1;
                col_idx.push(c);
                vals.push(v);
            }
        }

        for r in 0..rows {
            row_ptr[r + 1] += row_ptr[r];
        }

        Self {
            rows,
            cols,
            row_ptr,
            col_idx,
            vals,
        }
    }

    pub fn nnz(&self) -> usize {
        self.vals.len()
    }

    pub fn mul_vec(&self, z: &[Fp]) -> Vec<Fp> {
        assert_eq!(z.len(), self.cols);
        let mut out = vec![Fp::ZERO; self.rows];
        for r in 0..self.rows {
            let mut acc = Fp::ZERO;
            for idx in self.row_ptr[r]..self.row_ptr[r + 1] {
                acc = acc.add(self.vals[idx].mul(z[self.col_idx[idx]]));
            }
            out[r] = acc;
        }
        out
    }
}

#[derive(Clone, Debug)]
pub struct SparseCcs {
    pub m: usize,
    pub n: usize,
    pub matrices: Vec<SparseMatrix>,
    pub coeffs: Vec<Fp>,
    pub multisets: Vec<Vec<usize>>,
}

impl SparseCcs {
    pub fn eval_constraints(&self, z: &[Fp]) -> Vec<Fp> {
        assert_eq!(z.len(), self.n);
        let mzs: Vec<Vec<Fp>> = self.matrices.iter().map(|mat| mat.mul_vec(z)).collect();
        let mut out = vec![Fp::ZERO; self.m];

        for (term_idx, multiset) in self.multisets.iter().enumerate() {
            let c = self.coeffs[term_idx];
            for r in 0..self.m {
                let mut prod = c;
                for &mat_idx in multiset {
                    prod = prod.mul(mzs[mat_idx][r]);
                }
                out[r] = out[r].add(prod);
            }
        }
        out
    }

    pub fn is_satisfied(&self, z: &[Fp]) -> bool {
        self.eval_constraints(z).iter().all(|&v| v == Fp::ZERO)
    }

    pub fn total_nnz(&self) -> usize {
        self.matrices.iter().map(|m| m.nnz()).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sparse_ccs_r1cs_gate() {
        // z = [1, a, b, c], constraint: a * b - c = 0
        let a = SparseMatrix::from_triplets(1, 4, &[(0, 1, Fp::ONE)]);
        let b = SparseMatrix::from_triplets(1, 4, &[(0, 2, Fp::ONE)]);
        let c = SparseMatrix::from_triplets(1, 4, &[(0, 3, Fp::ONE)]);

        let ccs = SparseCcs {
            m: 1,
            n: 4,
            matrices: vec![a, b, c],
            coeffs: vec![Fp::ONE, Fp::ONE.neg()],
            multisets: vec![vec![0, 1], vec![2]],
        };

        let valid = vec![Fp::ONE, Fp::new(7), Fp::new(9), Fp::new(63)];
        assert!(ccs.is_satisfied(&valid));

        let invalid = vec![Fp::ONE, Fp::new(7), Fp::new(9), Fp::new(64)];
        assert!(!ccs.is_satisfied(&invalid));
    }
}
