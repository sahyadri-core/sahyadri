//! Protocol metrics derived from Ashwa's validated ORDER-DAG result.
//!
//! Semantics:
//! - `dag_score(B)` is the number of real blocks in `past(B)`, excluding B.
//! - `cumulative_work(B)` is the sum of effective work for blocks in `past(B)`.
//! - `block_work(B)` is B's own effective work and is stored separately.
//!
//! For a normal block B with chain parent CP and canonical mergeset M(B):
//! `score(B) = score(CP) + 1 + |M(B)|` and
//! `work(B) = work(CP) + block_work(CP) + sum(block_work(x), x in M(B))`.
//!
//! The real genesis and synthetic ORIGIN both start with zero past score/work.
//! Genesis itself contributes zero work, matching the chain's established
//! convention that accumulated work starts with blocks after genesis.

use sahyadri_consensus_core::BlueWorkType;
use sahyadri_utils::mem_size::MemSizeEstimator;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AshwaMetricsError {
    DagScoreOverflow,
    CumulativeWorkOverflow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AshwaMetricsData {
    pub dag_score: u64,
    pub cumulative_work: BlueWorkType,
    pub block_work: BlueWorkType,
}

impl MemSizeEstimator for AshwaMetricsData {}

impl AshwaMetricsData {
    /// Metrics for the synthetic ORIGIN root.
    pub const fn origin() -> Self {
        Self { dag_score: 0, cumulative_work: BlueWorkType::ZERO, block_work: BlueWorkType::ZERO }
    }

    /// Metrics for the real genesis block. Its past is only synthetic ORIGIN.
    /// Genesis work is deliberately zero and is not counted in descendants.
    pub const fn genesis() -> Self {
        Self::origin()
    }

    /// Returns cumulative work including this block's own work.
    ///
    /// `cumulative_work` describes the block's past. `block_work` is
    /// intentionally separate and is added exactly once when a descendant
    /// derives its own cumulative work.
    pub fn total_work_including_self(&self) -> Result<BlueWorkType, AshwaMetricsError> {
        let (total, overflow) = self.cumulative_work.overflowing_add(self.block_work);

        if overflow {
            return Err(AshwaMetricsError::CumulativeWorkOverflow);
        }

        Ok(total)
    }

    /// Derives metrics for a non-genesis block from its chain parent and the
    /// work values of its canonical ORDER-DAG mergeset.
    ///
    /// `mergeset_block_works` must represent exactly M(B), excluding both B
    /// and CP(B). Its iteration order is expected to be the validated Ashwa
    /// order, even though addition itself is commutative.
    pub fn derive_child<I>(chain_parent: Self, mergeset_block_works: I, block_work: BlueWorkType) -> Result<Self, AshwaMetricsError>
    where
        I: IntoIterator<Item = BlueWorkType>,
    {
        let mut added_blocks = 1u64; // include the chain parent itself
        let (mut cumulative_work, overflow) = chain_parent.cumulative_work.overflowing_add(chain_parent.block_work);
        if overflow {
            return Err(AshwaMetricsError::CumulativeWorkOverflow);
        }

        for merge_work in mergeset_block_works {
            added_blocks = added_blocks.checked_add(1).ok_or(AshwaMetricsError::DagScoreOverflow)?;
            let (sum, overflow) = cumulative_work.overflowing_add(merge_work);
            if overflow {
                return Err(AshwaMetricsError::CumulativeWorkOverflow);
            }
            cumulative_work = sum;
        }

        let dag_score = chain_parent.dag_score.checked_add(added_blocks).ok_or(AshwaMetricsError::DagScoreOverflow)?;

        Ok(Self { dag_score, cumulative_work, block_work })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_and_genesis_have_zero_past_metrics() {
        assert_eq!(AshwaMetricsData::origin(), AshwaMetricsData::genesis());
        assert_eq!(AshwaMetricsData::genesis().dag_score, 0);
        assert_eq!(AshwaMetricsData::genesis().cumulative_work, BlueWorkType::ZERO);
        assert_eq!(AshwaMetricsData::genesis().block_work, BlueWorkType::ZERO);
    }

    #[test]
    fn child_counts_chain_parent_and_each_canonical_merge_block() {
        let parent =
            AshwaMetricsData { dag_score: 7, cumulative_work: BlueWorkType::from_u64(100), block_work: BlueWorkType::from_u64(11) };
        let child = AshwaMetricsData::derive_child(
            parent,
            [BlueWorkType::from_u64(13), BlueWorkType::from_u64(17)],
            BlueWorkType::from_u64(19),
        )
        .unwrap();

        assert_eq!(child.dag_score, 10); // 7 + CP + 2 mergeset blocks
        assert_eq!(child.cumulative_work, BlueWorkType::from_u64(141)); // 100 + 11 + 13 + 17
        assert_eq!(child.block_work, BlueWorkType::from_u64(19)); // current block kept separately
    }

    #[test]
    fn total_work_includes_current_block_work() {
        let metrics =
            AshwaMetricsData { dag_score: 4, cumulative_work: BlueWorkType::from_u64(100), block_work: BlueWorkType::from_u64(17) };

        assert_eq!(metrics.total_work_including_self().unwrap(), BlueWorkType::from_u64(117));
    }

    #[test]
    fn total_work_overflow_is_rejected() {
        let metrics = AshwaMetricsData {
            cumulative_work: BlueWorkType::MAX,
            block_work: BlueWorkType::from_u64(1),
            ..AshwaMetricsData::origin()
        };

        assert_eq!(metrics.total_work_including_self(), Err(AshwaMetricsError::CumulativeWorkOverflow));
    }

    #[test]
    fn score_overflow_is_rejected() {
        let parent = AshwaMetricsData { dag_score: u64::MAX, ..AshwaMetricsData::origin() };
        assert_eq!(AshwaMetricsData::derive_child(parent, [], BlueWorkType::ZERO), Err(AshwaMetricsError::DagScoreOverflow));
    }

    #[test]
    fn cumulative_work_overflow_is_rejected() {
        let parent = AshwaMetricsData { cumulative_work: BlueWorkType::MAX, ..AshwaMetricsData::origin() };
        assert_eq!(
            AshwaMetricsData::derive_child(parent, [BlueWorkType::from_u64(1)], BlueWorkType::ZERO),
            Err(AshwaMetricsError::CumulativeWorkOverflow)
        );
    }

    #[test]
    fn metrics_round_trip_through_serde() {
        let expected = AshwaMetricsData {
            dag_score: 42,
            cumulative_work: BlueWorkType::from_u64(123456),
            block_work: BlueWorkType::from_u64(789),
        };
        let encoded = bincode::serialize(&expected).unwrap();
        let decoded: AshwaMetricsData = bincode::deserialize(&encoded).unwrap();
        assert_eq!(decoded, expected);
    }
}
