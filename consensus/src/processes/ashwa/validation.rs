use std::collections::{BTreeMap, BTreeSet};

use crate::processes::dagknight::{DagSnapshot, order_dag::OrderDagResult};

/// Structural validation failures for a DAGKnight ordering result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AshwaValidationError {
    OrderLengthMismatch,
    BlockSetMismatch,
    NonTopologicalOrder,
    SelectedTipNotDagTip,
    InvalidChainParentMap,
    MissingChainParent,
    ChainParentNotParent,
    ChainParentNotEarlier,
    InvalidConflictRoundCount,
    ConflictRoundConflictPointMismatch,
    ConflictRoundPartitionMismatch,
    ConflictRoundRankCountMismatch,
    ConflictRoundMinimumRankMismatch,
    ConflictRoundSelectionNotMinimum,
    ConflictRoundsDoNotConverge,
    InvalidContextualRankKey,
    ContextualRankPointNotAncestor,
}

/// Returns the chain ancestors in newest-to-oldest order,
/// including the genesis but excluding `tip`.
fn chain_ancestors<H: Copy + Ord>(tip: H, chain_parents: &BTreeMap<H, H>, genesis: H) -> Result<Vec<H>, AshwaValidationError> {
    let mut current = tip;
    let mut visited = BTreeSet::new();
    let mut path = Vec::new();

    loop {
        if !visited.insert(current) {
            return Err(AshwaValidationError::InvalidChainParentMap);
        }

        if current == genesis {
            return Ok(path);
        }

        let parent = *chain_parents.get(&current).ok_or(AshwaValidationError::InvalidChainParentMap)?;

        path.push(parent);
        current = parent;
    }
}

/// Independently reconstructs the latest common chain ancestor
/// of the currently remaining tips.
fn expected_conflict_point<H: Copy + Ord>(
    remaining: &BTreeSet<H>,
    chain_parents: &BTreeMap<H, H>,
    genesis: H,
) -> Result<H, AshwaValidationError> {
    let first_tip = *remaining.iter().next().ok_or(AshwaValidationError::InvalidConflictRoundCount)?;

    let first_path = chain_ancestors(first_tip, chain_parents, genesis)?;

    let mut other_paths = Vec::new();

    for &tip in remaining.iter().skip(1) {
        other_paths.push(chain_ancestors(tip, chain_parents, genesis)?);
    }

    for candidate in first_path {
        if other_paths.iter().all(|path| path.contains(&candidate)) {
            return Ok(candidate);
        }
    }

    Err(AshwaValidationError::ConflictRoundConflictPointMismatch)
}

/// Finds the first chain successor after `ancestor` on a tip's path.
fn expected_chain_successor<H: Copy + Ord>(ancestor: H, tip: H, chain_parents: &BTreeMap<H, H>) -> Result<H, AshwaValidationError> {
    let mut current = tip;
    let mut visited = BTreeSet::new();

    loop {
        if !visited.insert(current) {
            return Err(AshwaValidationError::InvalidChainParentMap);
        }

        let parent = *chain_parents.get(&current).ok_or(AshwaValidationError::InvalidChainParentMap)?;

        if parent == ancestor {
            return Ok(current);
        }

        current = parent;
    }
}

/// Reconstructs the exact ordered partition vector used by
/// ORDER-DAG: groups are ordered by their chain-successor key.
fn expected_partitions<H: Copy + Ord>(
    remaining: &BTreeSet<H>,
    conflict_point: H,
    chain_parents: &BTreeMap<H, H>,
) -> Result<Vec<BTreeSet<H>>, AshwaValidationError> {
    let mut groups = BTreeMap::<H, BTreeSet<H>>::new();

    for &tip in remaining {
        let successor = expected_chain_successor(conflict_point, tip, chain_parents)?;

        groups.entry(successor).or_default().insert(tip);
    }

    Ok(groups.into_values().collect())
}

/// Validates every Algorithm 2 conflict round and its sequential
/// elimination of losing partitions.
fn validate_conflict_rounds<H: Copy + Ord>(
    dag: &DagSnapshot<H>,
    result: &OrderDagResult<H>,
    genesis: H,
) -> Result<(), AshwaValidationError> {
    let mut remaining: BTreeSet<H> = dag.tips().into_iter().collect();
    let mut round_index = 0usize;

    while remaining.len() > 1 {
        let round = result.conflict_rounds.get(round_index).ok_or(AshwaValidationError::InvalidConflictRoundCount)?;

        let expected_point = expected_conflict_point(&remaining, &result.chain_parents, genesis)?;

        if round.conflict_point != expected_point {
            return Err(AshwaValidationError::ConflictRoundConflictPointMismatch);
        }

        let expected = expected_partitions(&remaining, expected_point, &result.chain_parents)?;

        if expected.len() < 2 || round.partitions != expected {
            return Err(AshwaValidationError::ConflictRoundPartitionMismatch);
        }

        if round.ranks.len() != round.partitions.len() {
            return Err(AshwaValidationError::ConflictRoundRankCountMismatch);
        }

        let actual_minimum = round.ranks.iter().copied().min().ok_or(AshwaValidationError::ConflictRoundRankCountMismatch)?;

        if actual_minimum != round.minimum_rank {
            return Err(AshwaValidationError::ConflictRoundMinimumRankMismatch);
        }

        let selected_is_minimum = round
            .partitions
            .iter()
            .zip(&round.ranks)
            .any(|(partition, rank)| *rank == round.minimum_rank && *partition == round.selected_partition);

        if !selected_is_minimum {
            return Err(AshwaValidationError::ConflictRoundSelectionNotMinimum);
        }

        remaining = round.selected_partition.clone();
        round_index += 1;
    }

    if round_index != result.conflict_rounds.len()
        || remaining.len() != 1
        || remaining.iter().next().copied() != Some(result.selected_tip)
    {
        return Err(AshwaValidationError::ConflictRoundsDoNotConverge);
    }

    Ok(())
}

/// Validates that ORDER-DAG returned a complete, topological and
/// internally consistent result for the supplied DAG.
///
/// This checks structural invariants. It is not a substitute for
/// validating the mathematical soundness of DAGKnight itself.
pub fn validate_order_result<H: Copy + Ord>(dag: &DagSnapshot<H>, result: &OrderDagResult<H>) -> Result<(), AshwaValidationError> {
    let blocks: BTreeSet<H> = dag.blocks().collect();

    if result.order.len() != blocks.len() {
        return Err(AshwaValidationError::OrderLengthMismatch);
    }

    // Build a unique block-to-position map.
    let mut positions = BTreeMap::<H, usize>::new();

    for (position, block) in result.order.iter().copied().enumerate() {
        if positions.insert(block, position).is_some() {
            return Err(AshwaValidationError::BlockSetMismatch);
        }
    }

    let ordered_blocks: BTreeSet<H> = positions.keys().copied().collect();

    if ordered_blocks != blocks {
        return Err(AshwaValidationError::BlockSetMismatch);
    }

    // Every DAG parent must precede its child.
    for block in blocks.iter().copied() {
        let block_position = *positions.get(&block).ok_or(AshwaValidationError::BlockSetMismatch)?;

        let parents = dag.parents_of(block).ok_or(AshwaValidationError::BlockSetMismatch)?;

        for parent in parents {
            let parent_position = *positions.get(parent).ok_or(AshwaValidationError::BlockSetMismatch)?;

            if parent_position >= block_position {
                return Err(AshwaValidationError::NonTopologicalOrder);
            }
        }
    }

    // ORDER-DAG must select an actual DAG tip.
    if !dag.tips().contains(&result.selected_tip) {
        return Err(AshwaValidationError::SelectedTipNotDagTip);
    }

    let genesis = dag.genesis().ok_or(AshwaValidationError::BlockSetMismatch)?;

    // Every non-genesis block must have exactly one immediate
    // chain parent, and genesis must not have a chain parent.
    if result.chain_parents.len() != blocks.len() - 1
        || result.chain_parents.contains_key(&genesis)
        || result.chain_parents.keys().any(|block| !blocks.contains(block))
    {
        return Err(AshwaValidationError::InvalidChainParentMap);
    }

    for block in blocks.iter().copied() {
        if block == genesis {
            continue;
        }

        let chain_parent = *result.chain_parents.get(&block).ok_or(AshwaValidationError::MissingChainParent)?;

        let is_immediate_parent = dag.parents_of(block).map_or(false, |parents| parents.contains(&chain_parent));

        if !is_immediate_parent {
            return Err(AshwaValidationError::ChainParentNotParent);
        }

        let parent_position = *positions.get(&chain_parent).ok_or(AshwaValidationError::ChainParentNotParent)?;

        let block_position = *positions.get(&block).ok_or(AshwaValidationError::BlockSetMismatch)?;

        if parent_position >= block_position {
            return Err(AshwaValidationError::ChainParentNotEarlier);
        }
    }

    // Algorithm 2: verify conflict rounds, exact partitions,
    // minimum-rank selection and final convergence.
    validate_conflict_rounds(dag, result, genesis)?;

    // Definition 5: every contextual rank must refer to an
    // existing block and a strict ancestor conflict point.
    for &(block, conflict_point) in result.contextual_ranks.keys() {
        if !blocks.contains(&block) || !blocks.contains(&conflict_point) {
            return Err(AshwaValidationError::InvalidContextualRankKey);
        }

        if !dag.is_ancestor(conflict_point, block) {
            return Err(AshwaValidationError::ContextualRankPointNotAncestor);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::cmp::Ordering;

    use crate::processes::dagknight::order_dag::{OrderDagDecisions, order_dag};

    struct LowestHash;

    impl OrderDagDecisions<u64> for LowestHash {
        fn compare_hash(&self, left: &u64, right: &u64) -> Ordering {
            left.cmp(right)
        }
    }

    fn fixture() -> (DagSnapshot<u64>, OrderDagResult<u64>) {
        let dag = DagSnapshot::new([
            (0u64, vec![]),
            (1, vec![0]),
            (2, vec![0]),
            (3, vec![1]),
            (4, vec![2]),
            (5, vec![3, 4]),
            (6, vec![5]),
            (7, vec![5]),
        ])
        .unwrap();

        let result = order_dag(&dag, &LowestHash).unwrap();

        (dag, result)
    }

    #[test]
    fn accepts_valid_nested_conflict_metadata() {
        let (dag, result) = fixture();

        assert_eq!(result.contextual_ranks.get(&(5, 0)), Some(&1));
        assert_eq!(result.conflict_rounds.len(), 1);
        assert_eq!(result.conflict_rounds[0].conflict_point, 5);

        assert_eq!(validate_order_result(&dag, &result), Ok(()));
    }

    #[test]
    fn rejects_wrong_conflict_point() {
        let (dag, mut result) = fixture();

        result.conflict_rounds[0].conflict_point = 0;

        assert_eq!(validate_order_result(&dag, &result), Err(AshwaValidationError::ConflictRoundConflictPointMismatch),);
    }

    #[test]
    fn rejects_conflict_partition_mismatch() {
        let (dag, mut result) = fixture();

        result.conflict_rounds[0].partitions[0] = BTreeSet::new();

        assert_eq!(validate_order_result(&dag, &result), Err(AshwaValidationError::ConflictRoundPartitionMismatch),);
    }

    #[test]
    fn rejects_conflict_rank_count_mismatch() {
        let (dag, mut result) = fixture();

        result.conflict_rounds[0].ranks.pop();

        assert_eq!(validate_order_result(&dag, &result), Err(AshwaValidationError::ConflictRoundRankCountMismatch),);
    }

    #[test]
    fn rejects_incorrect_conflict_minimum_rank() {
        let (dag, mut result) = fixture();

        result.conflict_rounds[0].minimum_rank = usize::MAX;

        assert_eq!(validate_order_result(&dag, &result), Err(AshwaValidationError::ConflictRoundMinimumRankMismatch),);
    }

    #[test]
    fn rejects_selection_from_a_non_minimum_partition() {
        let (dag, mut result) = fixture();

        let round = &mut result.conflict_rounds[0];

        round.ranks = vec![0, 1];
        round.minimum_rank = 0;
        round.selected_partition = round.partitions[1].clone();

        assert_eq!(validate_order_result(&dag, &result), Err(AshwaValidationError::ConflictRoundSelectionNotMinimum),);
    }

    #[test]
    fn rejects_contextual_rank_for_unknown_block() {
        let (dag, mut result) = fixture();

        result.contextual_ranks.insert((99, 0), 1);

        assert_eq!(validate_order_result(&dag, &result), Err(AshwaValidationError::InvalidContextualRankKey),);
    }

    #[test]
    fn rejects_contextual_rank_without_strict_ancestor() {
        let (dag, mut result) = fixture();

        result.contextual_ranks.insert((5, 5), 1);

        assert_eq!(validate_order_result(&dag, &result), Err(AshwaValidationError::ContextualRankPointNotAncestor),);
    }

    #[test]
    fn rejects_missing_conflict_round() {
        let (dag, mut result) = fixture();

        result.conflict_rounds.clear();

        assert_eq!(validate_order_result(&dag, &result), Err(AshwaValidationError::InvalidConflictRoundCount),);
    }

    #[test]
    fn rejects_extra_conflict_round_after_convergence() {
        let (dag, mut result) = fixture();

        let duplicate_round = result.conflict_rounds[0].clone();
        result.conflict_rounds.push(duplicate_round);

        assert_eq!(validate_order_result(&dag, &result), Err(AshwaValidationError::ConflictRoundsDoNotConverge),);
    }
}
