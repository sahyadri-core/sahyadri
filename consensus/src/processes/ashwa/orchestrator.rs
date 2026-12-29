use crate::processes::dagknight::order_dag::{
    OrderDagCache, OrderDagDecisions, order_dag, order_dag_with_cache, order_dag_with_cache_for_ephemeral_candidate,
};

use super::ordering::AshwaHashOrder;
use super::{AshwaError, AshwaOrderingResult, DagContext, validate_order_result};

/// Ashwa consensus orchestrator.
///
/// The orchestrator owns the protocol-specific DAGKnight decisions
/// and exposes one validated canonical-ordering entry point.
///
/// It deliberately does not mutate consensus storage or invoke the
/// live legacy ordering pipeline.
pub struct AshwaOrchestrator<D> {
    decisions: D,
}

impl<D> AshwaOrchestrator<D> {
    pub fn new(decisions: D) -> Self {
        Self { decisions }
    }

    pub fn decisions(&self) -> &D {
        &self.decisions
    }

    /// Runs DAGKnight ORDER-DAG and validates its structural output.
    pub fn order<H>(&self, context: &DagContext<H>) -> Result<AshwaOrderingResult<H>, AshwaError>
    where
        H: Copy + Ord,
        D: OrderDagDecisions<H>,
    {
        let result = order_dag(context.dag(), &self.decisions).map_err(AshwaError::DagKnight)?;

        validate_order_result(context.dag(), &result).map_err(AshwaError::InvalidOrdering)?;

        Ok(AshwaOrderingResult::from_dagknight(result))
    }

    /// Runs validated ORDER-DAG using a caller-owned, thread-safe cache.
    ///
    /// The caller must scope this cache to one immutable parent-topology
    /// domain and one fixed set of canonical ordering rules.
    pub fn order_with_cache<H>(&self, context: &DagContext<H>, cache: &OrderDagCache<H>) -> Result<AshwaOrderingResult<H>, AshwaError>
    where
        H: Copy + Ord,
        D: OrderDagDecisions<H>,
    {
        let result = order_dag_with_cache(context.dag(), &self.decisions, cache).map_err(AshwaError::DagKnight)?;

        validate_order_result(context.dag(), &result).map_err(AshwaError::InvalidOrdering)?;

        Ok(AshwaOrderingResult::from_dagknight(result))
    }

    /// Orders a one-tip virtual candidate without caching its synthetic root.
    /// Ancestor past-order results continue to use the bounded reusable cache.
    pub fn order_ephemeral_candidate_with_cache<H>(
        &self,
        context: &DagContext<H>,
        cache: &OrderDagCache<H>,
    ) -> Result<AshwaOrderingResult<H>, AshwaError>
    where
        H: Copy + Ord,
        D: OrderDagDecisions<H>,
    {
        let result =
            order_dag_with_cache_for_ephemeral_candidate(context.dag(), &self.decisions, cache).map_err(AshwaError::DagKnight)?;

        validate_order_result(context.dag(), &result).map_err(AshwaError::InvalidOrdering)?;

        Ok(AshwaOrderingResult::from_dagknight(result))
    }
}

/// Canonical Sahyadri Ashwa orchestrator for real block hashes.
impl AshwaOrchestrator<AshwaHashOrder> {
    /// Creates the protocol-default orchestrator.
    pub fn canonical() -> Self {
        Self::new(AshwaHashOrder)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::cmp::Ordering;

    use sahyadri_hashes::Hash;

    use crate::processes::dagknight::order_dag::OrderDagDecisions;

    struct LowestHash;

    impl OrderDagDecisions<u64> for LowestHash {
        fn compare_hash(&self, left: &u64, right: &u64) -> Ordering {
            left.cmp(right)
        }
    }

    #[test]
    fn ashwa_orchestrates_and_validates_dagknight_ordering() {
        let context = DagContext::new([(0u64, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![1]), (4, vec![2])]).unwrap();

        let ashwa = AshwaOrchestrator::new(LowestHash);

        let result = ashwa.order(&context).unwrap();

        assert_eq!(result.selected_tip, 3);
        assert_eq!(result.order, vec![0, 1, 3, 2, 4]);

        assert_eq!(result.chain_parents, std::collections::BTreeMap::from([(1, 0), (2, 0), (3, 1), (4, 2),]));
    }

    #[test]
    fn canonical_orchestrator_orders_real_sahyadri_hashes() {
        fn hash(value: u8) -> Hash {
            let mut bytes = [0u8; 32];
            bytes[31] = value;
            Hash::from_bytes(bytes)
        }

        let genesis = hash(0);
        let left = hash(1);
        let right = hash(2);
        let left_tip = hash(3);
        let right_tip = hash(4);

        let context = DagContext::new([
            (genesis, vec![]),
            (left, vec![genesis]),
            (right, vec![genesis]),
            (left_tip, vec![left]),
            (right_tip, vec![right]),
        ])
        .unwrap();

        let ashwa = AshwaOrchestrator::canonical();
        let result = ashwa.order(&context).unwrap();

        assert_eq!(result.selected_tip, left_tip);
        assert_eq!(result.order, vec![genesis, left, left_tip, right, right_tip]);
    }

    #[test]
    fn dag_context_rejects_multiple_genesis_blocks() {
        let result = DagContext::new([(0u64, vec![]), (1, vec![]), (2, vec![0, 1])]);

        assert!(matches!(result, Err(super::super::DagContextError::MissingUniqueGenesis)));
    }
}
