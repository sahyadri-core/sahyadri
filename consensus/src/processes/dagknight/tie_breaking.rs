//! DAGKnight Algorithm 4: Rank tie-breaking.
//!
//! Implements the paper's complete k' sweep:
//! floor(mutual_rank / 2) ..= mutual_rank.
//!
//! The virtual block is conceptual and is never inserted into DagSnapshot.
//! Its parents are the tips of the supplied conflict-zone DAG.

use std::cmp::Ordering;
use std::collections::BTreeSet;

use super::DagSnapshot;
use super::k_coloring::{KColoringError, KColoringRules, k_coloring_virtual};
use super::rank::rank_deficit;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TieBreakingError {
    InvalidDag,
    NoTiedPartitions,
    NeedMultiplePartitions,
    EmptyPartition,
    NonTipPartition,
    OverlappingPartitions,
    NonAgreeingPartition,
    Coloring(KColoringError),
    InvalidMutualRank,
    IncomparablePartitionMaxima,
}

/// Diagnostic result of Algorithm 4.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TieBreakOutcome<H: Copy + Ord> {
    pub winner_index: usize,
    pub winning_partition: BTreeSet<H>,
    pub mutual_rank: usize,
    pub reference_k: usize,
    pub reference_cluster: BTreeSet<H>,
    pub witness_sets: Vec<BTreeSet<H>>,
    /// Every topological maximum of each partition's witness set.
    pub maximal_witnesses: Vec<BTreeSet<H>>,
    pub conditioned_colorings: usize,
}

/// Finds the unique genesis of the supplied conflict-zone DAG.
fn context_genesis<H: Copy + Ord>(dag: &DagSnapshot<H>) -> Result<H, TieBreakingError> {
    let roots: Vec<H> = dag.blocks().filter(|&block| dag.parents_of(block).map_or(false, |parents| parents.is_empty())).collect();

    if roots.len() != 1 {
        return Err(TieBreakingError::InvalidDag);
    }

    Ok(roots[0])
}

/// Returns every topological maximum of a witness set.
///
/// A maximum is a block with no strict descendant inside the set.
/// Multiple incomparable maxima are preserved; hash order must not
/// turn a partial order into an invented protocol ordering.
fn topological_maxima<H: Copy + Ord>(dag: &DagSnapshot<H>, witnesses: &BTreeSet<H>) -> BTreeSet<H> {
    witnesses
        .iter()
        .copied()
        .filter(|&candidate| !witnesses.iter().copied().any(|other| candidate != other && dag.is_ancestor(candidate, other)))
        .collect()
}

/// Compares two sets of topological maxima.
///
/// Returns:
/// - Less if every element of `left` is equal to or an ancestor of
///   every element of `right`, with at least one strict relation.
/// - Greater for the reverse relation.
/// - Equal for identical sets.
/// - None if the DAG topology does not order the sets.
///
/// This deliberately does not use a pairwise topology/hash comparator:
/// such a comparator can be non-transitive.
fn compare_topology_sets<H: Copy + Ord>(dag: &DagSnapshot<H>, left: &BTreeSet<H>, right: &BTreeSet<H>) -> Option<Ordering> {
    // Ashwa completion rule:
    // An empty witness set means no excessive-rank witness was found.
    // Treat it as the bottom element when minimizing max(C_i).
    match (left.is_empty(), right.is_empty()) {
        (true, true) => return Some(Ordering::Equal),
        (true, false) => return Some(Ordering::Less),
        (false, true) => return Some(Ordering::Greater),
        (false, false) => {}
    }

    if left == right {
        return Some(Ordering::Equal);
    }

    let left_before_right = left.iter().all(|&l| right.iter().all(|&r| l == r || dag.is_ancestor(l, r)));

    let right_before_left = right.iter().all(|&r| left.iter().all(|&l| r == l || dag.is_ancestor(r, l)));

    match (left_before_right, right_before_left) {
        (true, false) => Some(Ordering::Less),
        (false, true) => Some(Ordering::Greater),
        _ => None,
    }
}

/// Returns the minimum canonical hash in a partition.
///
/// Sahyadri extension: this key deterministically resolves cases where
/// topology does not distinguish the partitions' maximal witness sets.
/// The paper says to break ties by hash but does not specify this exact
/// partition-key construction.
fn partition_hash_key<H: Copy + Ord, R: KColoringRules<H>>(partition: &BTreeSet<H>, rules: &R) -> Result<H, TieBreakingError> {
    partition
        .iter()
        .copied()
        .min_by(|left, right| rules.compare_hash(left, right).then_with(|| left.cmp(right)))
        .ok_or(TieBreakingError::EmptyPartition)
}

/// Selects the winner in two stages:
///
/// 1. Retain only globally topology-minimal maximal-witness sets.
/// 2. Resolve equal or incomparable minima by canonical partition hash.
///
/// Do not combine an incomparable topology result with hash fallback
/// incrementally in a pairwise scan: that combined relation can be
/// non-transitive and make the winner depend on input partition order.
///
/// This two-stage selection is a deterministic Sahyadri completion
/// for the partial-order argmin cases.
fn select_winner_index<H: Copy + Ord, R: KColoringRules<H>>(
    dag: &DagSnapshot<H>,
    maximal_witnesses: &[BTreeSet<H>],
    tied_partitions: &[BTreeSet<H>],
    rules: &R,
) -> Result<usize, TieBreakingError> {
    if tied_partitions.len() < 2 || maximal_witnesses.len() != tied_partitions.len() {
        return Err(TieBreakingError::InvalidDag);
    }

    let partition_keys =
        tied_partitions.iter().map(|partition| partition_hash_key(partition, rules)).collect::<Result<Vec<_>, _>>()?;

    // A candidate is not minimal if another candidate is strictly
    // before it according to the topology-set partial order.
    let mut topology_minima = Vec::new();

    for candidate_index in 0..maximal_witnesses.len() {
        let is_dominated = (0..maximal_witnesses.len()).any(|other_index| {
            other_index != candidate_index
                && compare_topology_sets(dag, &maximal_witnesses[other_index], &maximal_witnesses[candidate_index])
                    == Some(Ordering::Less)
        });

        if !is_dominated {
            topology_minima.push(candidate_index);
        }
    }

    let mut winner_index = *topology_minima.first().ok_or(TieBreakingError::InvalidDag)?;

    // Hash ordering is used only among global topology minima.
    // H::Ord and the partition set provide deterministic final
    // fallbacks if a custom hash comparator reports equality.
    for &candidate_index in topology_minima.iter().skip(1) {
        let ordering = rules
            .compare_hash(&partition_keys[candidate_index], &partition_keys[winner_index])
            .then_with(|| partition_keys[candidate_index].cmp(&partition_keys[winner_index]))
            .then_with(|| tied_partitions[candidate_index].cmp(&tied_partitions[winner_index]));

        if ordering == Ordering::Less {
            winner_index = candidate_index;
        }
    }

    Ok(winner_index)
}

/// Executes DAGKnight Algorithm 4.
///
/// `mutual_rank` is the common rank of the tied partitions, supplied
/// by Algorithm 2 after its minimum-rank calculation.
///
/// For each partition P_i:
/// - Compute its conditioned chain for every k' in
///   floor(mutual_rank / 2) ..= mutual_rank.
/// - Collect F blocks whose anticone intersects that chain in
///   more than k' blocks.
/// - Compute all topological maxima of each C_i.
/// - Compare all topological maxima according to DAG ancestry.
/// - Use canonical partition hash ordering when topology ties or
///   cannot compare the maxima sets.
///
/// Protocol-extension note:
/// The paper does not explicitly define empty C_i or incomparable
/// maxima-set handling. This implementation treats an empty maxima
/// set as the bottom element and uses the minimum partition hash as
/// a deterministic fallback. These are Sahyadri completion rules,
/// not claimed to be literal paper-defined rules.
pub fn tie_break<H: Copy + Ord, R: KColoringRules<H>>(
    dag: &DagSnapshot<H>,
    tied_partitions: &[BTreeSet<H>],
    mutual_rank: usize,
    rules: &R,
) -> Result<TieBreakOutcome<H>, TieBreakingError> {
    if tied_partitions.is_empty() {
        return Err(TieBreakingError::NoTiedPartitions);
    }

    if tied_partitions.len() < 2 {
        return Err(TieBreakingError::NeedMultiplePartitions);
    }

    // Keep this validation aligned with Calculate-Rank's current
    // conservative |G|^2 implementation cap.
    //
    // The paper's tighter |G| termination statement is not established
    // for the current implementation; see the wide-star Rank regression.
    let block_count = dag.blocks().count();

    let maximum_rank = block_count.checked_mul(block_count).ok_or(TieBreakingError::InvalidMutualRank)?;

    if mutual_rank > maximum_rank {
        return Err(TieBreakingError::InvalidMutualRank);
    }

    // Validate that this conflict zone has one well-defined genesis.
    // The genesis is not automatically inserted into any C_i.
    let _genesis = context_genesis(dag)?;
    let tips: BTreeSet<H> = dag.tips().into_iter().collect();

    // Validate that the supplied groups are nonempty, tip-only,
    // pairwise disjoint, and internally agreeing.
    let mut seen = BTreeSet::new();

    for partition in tied_partitions {
        if partition.is_empty() {
            return Err(TieBreakingError::EmptyPartition);
        }

        if partition.iter().any(|tip| !tips.contains(tip)) {
            return Err(TieBreakingError::NonTipPartition);
        }

        for &tip in partition {
            if !seen.insert(tip) {
                return Err(TieBreakingError::OverlappingPartitions);
            }
        }

        let Some(&first) = partition.iter().next() else {
            return Err(TieBreakingError::EmptyPartition);
        };

        for &other in partition.iter().skip(1) {
            let agrees = rules.agrees(dag, first, other).map_err(TieBreakingError::Coloring)?;

            if !agrees {
                return Err(TieBreakingError::NonAgreeingPartition);
            }
        }
    }

    // Algorithm 4, line 3:
    // F = K-Colouring(virtual(G), G, floor(sqrt(k)), true).
    let reference_k = rank_deficit(mutual_rank);

    let reference = k_coloring_virtual(dag, reference_k, true, None, rules).map_err(TieBreakingError::Coloring)?;

    let reference_cluster = reference.blues;

    let first_k_prime = mutual_rank / 2;
    let mut witness_sets = Vec::with_capacity(tied_partitions.len());
    let mut maximal_witnesses = Vec::with_capacity(tied_partitions.len());
    let mut conditioned_colorings = 0usize;

    // Precompute anticones of F blocks once instead of every (partition, k_prime).
    let reference_anticones: Vec<(H, Vec<H>)> = if first_k_prime < block_count {
        reference_cluster.iter().copied().map(|block| (block, dag.anticone(block))).collect()
    } else {
        Vec::new()
    };

    // Algorithm 4, lines 4-7.
    for partition in tied_partitions {
        // C_i is exactly the union of qualifying F blocks.
        // Do not inject genesis: Algorithm 4 does not specify that step.
        let mut witnesses = BTreeSet::new();

        for k_prime in first_k_prime..=mutual_rank {
            // Exact equivalence: chain is a subset of dag blocks, so
            // conflict_count <= chain.len() <= block_count <= k_prime.
            // Thus conflict_count > k_prime is impossible for all k_prime >= block_count.
            if k_prime >= block_count {
                let _ = k_coloring_virtual(dag, mutual_rank, false, Some(partition), rules).map_err(TieBreakingError::Coloring)?;
                conditioned_colorings += mutual_rank - k_prime + 1;
                break;
            }

            let conditioned = k_coloring_virtual(dag, k_prime, false, Some(partition), rules).map_err(TieBreakingError::Coloring)?;

            conditioned_colorings += 1;

            let chain: BTreeSet<H> = conditioned.chain.into_iter().collect();

            for (block, anticone) in &reference_anticones {
                if witnesses.contains(block) {
                    continue;
                }

                let conflict_count = anticone.iter().filter(|candidate| chain.contains(candidate)).count();

                if conflict_count > k_prime {
                    witnesses.insert(*block);
                }
            }
        }

        let maxima = topological_maxima(dag, &witnesses);

        witness_sets.push(witnesses);
        maximal_witnesses.push(maxima);
    }

    // Algorithm 4, line 8:
    // Select argmin_i max(C_i) using topology.
    // Empty maxima use Ashwa's bottom-element completion rule.
    // Canonical hash ordering resolves equal or incomparable maxima.
    let winner_index = select_winner_index(dag, &maximal_witnesses, tied_partitions, rules)?;

    Ok(TieBreakOutcome {
        winner_index,
        winning_partition: tied_partitions[winner_index].clone(),
        mutual_rank,
        reference_k,
        reference_cluster,
        witness_sets,
        maximal_witnesses,
        conditioned_colorings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    struct AllAgree;

    impl KColoringRules<u64> for AllAgree {
        fn agrees(&self, _dag: &DagSnapshot<u64>, _parent: u64, _current: u64) -> Result<bool, KColoringError> {
            Ok(true)
        }

        fn rank(&self, _dag: &DagSnapshot<u64>, _block: u64) -> Result<usize, KColoringError> {
            Ok(0)
        }
    }

    struct ReverseHash;

    impl KColoringRules<u64> for ReverseHash {
        fn agrees(&self, _dag: &DagSnapshot<u64>, _parent: u64, _current: u64) -> Result<bool, KColoringError> {
            Ok(true)
        }

        fn rank(&self, _dag: &DagSnapshot<u64>, _block: u64) -> Result<usize, KColoringError> {
            Ok(0)
        }

        fn compare_hash(&self, left: &u64, right: &u64) -> Ordering {
            right.cmp(left)
        }
    }

    fn two_branch_dag() -> DagSnapshot<u64> {
        DagSnapshot::new([(0u64, vec![]), (1, vec![0]), (2, vec![0])]).unwrap()
    }

    fn two_single_tip_partitions() -> Vec<BTreeSet<u64>> {
        vec![BTreeSet::from([1]), BTreeSet::from([2])]
    }

    fn assert_tie_break_permutation_invariant<R: KColoringRules<u64>>(
        dag: &DagSnapshot<u64>,
        partitions: &[BTreeSet<u64>],
        mutual_rank: usize,
        rules: &R,
    ) {
        assert_eq!(partitions.len(), 3);

        let baseline =
            tie_break(dag, partitions, mutual_rank, rules).unwrap_or_else(|error| panic!("Baseline tie_break failed: {:?}", error));

        let expected_witnesses: BTreeMap<_, _> = partitions.iter().cloned().zip(baseline.witness_sets.iter().cloned()).collect();

        let expected_maxima: BTreeMap<_, _> = partitions.iter().cloned().zip(baseline.maximal_witnesses.iter().cloned()).collect();

        let permutations: [[usize; 3]; 6] = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];

        for permutation in permutations {
            let reordered: Vec<BTreeSet<u64>> = permutation.iter().map(|&index| partitions[index].clone()).collect();

            let outcome = tie_break(dag, &reordered, mutual_rank, rules)
                .unwrap_or_else(|error| panic!("Permuted tie_break failed: {:?}", error));

            assert_eq!(
                outcome.winning_partition, baseline.winning_partition,
                "Winner changed under partition permutation {:?}",
                permutation,
            );

            let actual_witnesses: BTreeMap<_, _> = reordered.iter().cloned().zip(outcome.witness_sets.iter().cloned()).collect();

            let actual_maxima: BTreeMap<_, _> = reordered.iter().cloned().zip(outcome.maximal_witnesses.iter().cloned()).collect();

            assert_eq!(actual_witnesses, expected_witnesses);
            assert_eq!(actual_maxima, expected_maxima);
            assert_eq!(outcome.reference_cluster, baseline.reference_cluster);
            assert_eq!(outcome.conditioned_colorings, baseline.conditioned_colorings);
        }
    }

    // Generate rooted DAGs whose direct-parent sets are antichains.
    fn enumerate_tie_break_dags(
        entries: &mut Vec<(u64, Vec<u64>)>,
        target_blocks: usize,
        checked_dags: &mut usize,
        checked_cases: &mut usize,
    ) {
        if entries.len() == target_blocks {
            let dag = DagSnapshot::new(entries.clone()).expect("generated tie-breaking DAG must be valid");

            *checked_dags += 1;

            let tips: Vec<u64> = dag.tips().into_iter().collect();

            if tips.len() >= 3 {
                // Use three disjoint singleton tip partitions.
                let partitions = vec![BTreeSet::from([tips[0]]), BTreeSet::from([tips[1]]), BTreeSet::from([tips[2]])];

                for mutual_rank in 0..=2 {
                    assert_tie_break_permutation_invariant(&dag, &partitions, mutual_rank, &AllAgree);

                    assert_tie_break_permutation_invariant(&dag, &partitions, mutual_rank, &ReverseHash);

                    *checked_cases += 2;
                }
            }

            return;
        }

        let current_dag = DagSnapshot::new(entries.clone()).expect("partial generated tie-breaking DAG must be valid");

        let next_block = entries.len() as u64;
        let subset_count = 1usize << entries.len();

        for mask in 1..subset_count {
            let parents: Vec<u64> =
                (0..entries.len()).filter_map(|index| ((mask & (1usize << index)) != 0).then_some(index as u64)).collect();

            let mut is_antichain = true;

            'pairs: for i in 0..parents.len() {
                for j in (i + 1)..parents.len() {
                    if current_dag.is_ancestor(parents[i], parents[j]) || current_dag.is_ancestor(parents[j], parents[i]) {
                        is_antichain = false;
                        break 'pairs;
                    }
                }
            }

            if !is_antichain {
                continue;
            }

            entries.push((next_block, parents));

            enumerate_tie_break_dags(entries, target_blocks, checked_dags, checked_cases);

            entries.pop();
        }
    }

    #[test]
    fn resolves_two_equal_rank_branches_using_witnesses() {
        let dag = DagSnapshot::new([(0u64, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![1]), (4, vec![2])]).unwrap();

        let partitions = vec![BTreeSet::from([3]), BTreeSet::from([4])];

        // Exercise Algorithm 4 with mutual rank 1.
        let result = tie_break(&dag, &partitions, 1, &AllAgree).unwrap();

        assert_eq!(result.winner_index, 0);
        assert_eq!(result.winning_partition, BTreeSet::from([3]));
        assert_eq!(result.reference_k, 1);
        assert_eq!(result.conditioned_colorings, 4);

        assert_eq!(result.witness_sets, vec![BTreeSet::from([2]), BTreeSet::from([1, 3])]);

        assert_eq!(result.maximal_witnesses, vec![BTreeSet::from([2]), BTreeSet::from([3])]);
    }

    #[test]
    fn empty_witness_is_bottom_and_wins_recovery_tie() {
        let dag = two_branch_dag();
        let partitions = two_single_tip_partitions();

        let result = tie_break(&dag, &partitions, 0, &AllAgree).unwrap();

        assert_eq!(result.witness_sets, vec![BTreeSet::new(), BTreeSet::from([1]),]);

        assert_eq!(result.maximal_witnesses, vec![BTreeSet::new(), BTreeSet::from([1]),]);

        assert_eq!(result.winning_partition, BTreeSet::from([1]));

        // Reversing input partition order must not change the winner.
        let reversed = vec![BTreeSet::from([2]), BTreeSet::from([1])];

        let reversed_result = tie_break(&dag, &reversed, 0, &AllAgree).unwrap();

        assert_eq!(reversed_result.winning_partition, BTreeSet::from([1]));
    }

    #[test]
    fn three_block_fork_resolves_with_empty_witness_sets() {
        let dag = two_branch_dag();
        let partitions = two_single_tip_partitions();

        let result = tie_break(&dag, &partitions, 4, &AllAgree).unwrap();

        assert_eq!(result.witness_sets, vec![BTreeSet::new(), BTreeSet::new()]);

        assert_eq!(result.maximal_witnesses, vec![BTreeSet::new(), BTreeSet::new()]);

        assert_eq!(result.winning_partition, BTreeSet::from([1]));
    }

    #[test]
    fn rejects_mutual_rank_above_rank_search_bound() {
        let dag = two_branch_dag();
        let partitions = two_single_tip_partitions();

        assert_eq!(tie_break(&dag, &partitions, 10, &AllAgree), Err(TieBreakingError::InvalidMutualRank));
    }

    #[test]
    fn empty_witness_hash_fallback_is_partition_order_independent() {
        let dag = two_branch_dag();

        let forward = vec![BTreeSet::from([1u64]), BTreeSet::from([2u64])];

        let reversed = vec![forward[1].clone(), forward[0].clone()];

        let first = tie_break(&dag, &forward, 4, &ReverseHash).unwrap();
        let second = tie_break(&dag, &reversed, 4, &ReverseHash).unwrap();

        assert_eq!(first.witness_sets, vec![BTreeSet::new(), BTreeSet::new()],);

        assert_eq!(second.witness_sets, vec![BTreeSet::new(), BTreeSet::new()],);

        // ReverseHash prefers block 2 over block 1.
        assert_eq!(first.winning_partition, BTreeSet::from([2]));
        assert_eq!(second.winning_partition, BTreeSet::from([2]));
    }

    #[test]
    fn preserves_multiple_incomparable_topological_maxima() {
        let dag = two_branch_dag();
        let witnesses = BTreeSet::from([1, 2]);

        let maxima = topological_maxima(&dag, &witnesses);

        assert_eq!(maxima, BTreeSet::from([1, 2]));
    }

    #[test]
    fn topology_set_comparison_does_not_order_incomparable_maxima() {
        let dag = two_branch_dag();

        let left = BTreeSet::from([1]);
        let right = BTreeSet::from([2]);

        assert_eq!(compare_topology_sets(&dag, &left, &right), None);
    }

    #[test]
    fn topology_set_comparison_orders_ancestor_before_descendant() {
        let dag = DagSnapshot::new([(0u64, vec![]), (1, vec![0]), (2, vec![1])]).unwrap();

        let ancestor = BTreeSet::from([0]);
        let descendant = BTreeSet::from([2]);

        assert_eq!(compare_topology_sets(&dag, &ancestor, &descendant), Some(Ordering::Less));
    }

    #[test]
    fn evaluates_the_complete_paper_k_prime_range() {
        let dag =
            DagSnapshot::new([(0u64, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![1]), (4, vec![2]), (5, vec![3]), (6, vec![4])])
                .unwrap();

        let partitions = vec![BTreeSet::from([5]), BTreeSet::from([6])];

        // floor(4 / 2)..=4 means k'=2, 3, 4.
        let result = tie_break(&dag, &partitions, 4, &AllAgree).unwrap();

        assert_eq!(result.conditioned_colorings, 6);
        assert_eq!(result.reference_k, 2);

        assert_eq!(result.witness_sets, vec![BTreeSet::from([2, 4]), BTreeSet::from([1, 3, 5])]);

        assert_eq!(result.maximal_witnesses, vec![BTreeSet::from([4]), BTreeSet::from([5])]);
    }

    #[test]
    fn evaluates_odd_mutual_rank_k_prime_range() {
        let dag =
            DagSnapshot::new([(0u64, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![1]), (4, vec![2]), (5, vec![3]), (6, vec![4])])
                .unwrap();

        let partitions = vec![BTreeSet::from([5u64]), BTreeSet::from([6u64])];

        // floor(5 / 2)..=5 means k' = 2, 3, 4, 5.
        // Four conditioned colourings per partition.
        let result = tie_break(&dag, &partitions, 5, &AllAgree).unwrap();

        assert_eq!(result.reference_k, 2);
        assert_eq!(result.conditioned_colorings, 8);
    }

    #[test]
    fn winner_is_invariant_to_partition_input_order() {
        let dag = DagSnapshot::new([(0u64, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![1]), (4, vec![2])]).unwrap();

        let forward = vec![BTreeSet::from([3]), BTreeSet::from([4])];
        let reversed = vec![forward[1].clone(), forward[0].clone()];

        let a = tie_break(&dag, &forward, 1, &AllAgree).unwrap();
        let b = tie_break(&dag, &reversed, 1, &AllAgree).unwrap();

        assert_eq!(a.winning_partition, BTreeSet::from([3]));
        assert_eq!(b.winning_partition, BTreeSet::from([3]));
    }

    #[test]
    fn topology_minima_precede_hash_fallback_in_three_way_cycle() {
        // Witness maxima:
        //
        // A = 30, B = 10, C = 20
        //
        // A is an ancestor of B.
        // B and C are incomparable.
        // C and A are incomparable.
        //
        // Hash keys are B < C < A.
        //
        // Incremental pairwise topology/hash comparison creates:
        // A beats B, B beats C, C beats A.
        //
        // The correct deterministic completion first removes
        // topology-dominated B, then chooses C over A by hash.

        let dag = DagSnapshot::new([
            (0u64, vec![]),
            (30, vec![0]),
            (10, vec![30]),
            (20, vec![0]),
            (31, vec![30]),
            (11, vec![10]),
            (21, vec![20]),
            (1, vec![0]),
            (2, vec![0]),
            (3, vec![0]),
        ])
        .unwrap();

        // These are three valid, disjoint singleton tip partitions.
        // Their canonical hash keys satisfy 1 < 2 < 3.
        let partitions = vec![
            BTreeSet::from([3u64]), // A
            BTreeSet::from([1u64]), // B
            BTreeSet::from([2u64]), // C
        ];

        let maxima = vec![
            BTreeSet::from([30u64]), // A
            BTreeSet::from([10u64]), // B
            BTreeSet::from([20u64]), // C
        ];

        assert_eq!(compare_topology_sets(&dag, &maxima[0], &maxima[1]), Some(Ordering::Less),);

        assert_eq!(compare_topology_sets(&dag, &maxima[1], &maxima[2]), None,);

        assert_eq!(compare_topology_sets(&dag, &maxima[2], &maxima[0]), None,);

        // Reproduce the old sequential pairwise scan to prove the
        // regression actually distinguishes the previous behaviour.
        let keys: Vec<u64> = partitions.iter().map(|partition| *partition.iter().next().unwrap()).collect();

        let legacy_scan = |sequence: &[usize]| -> usize {
            let mut winner = sequence[0];

            for &candidate in sequence.iter().skip(1) {
                let topology = compare_topology_sets(&dag, &maxima[candidate], &maxima[winner]).unwrap_or(Ordering::Equal);

                let ordering = topology.then_with(|| keys[candidate].cmp(&keys[winner]));

                if ordering == Ordering::Less {
                    winner = candidate;
                }
            }

            winner
        };

        assert_eq!(legacy_scan(&[0, 1, 2]), 2);
        assert_eq!(legacy_scan(&[1, 2, 0]), 0);

        // The new two-stage selector must choose C regardless
        // of input order.
        let permutations: [[usize; 3]; 6] = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];

        for permutation in permutations {
            let reordered_partitions: Vec<_> = permutation.iter().map(|&index| partitions[index].clone()).collect();

            let reordered_maxima: Vec<_> = permutation.iter().map(|&index| maxima[index].clone()).collect();

            let winner = select_winner_index(&dag, &reordered_maxima, &reordered_partitions, &AllAgree).unwrap();

            assert_eq!(
                reordered_partitions[winner],
                BTreeSet::from([2u64]),
                "Three-way topology/hash cycle changed winner under {:?}",
                permutation,
            );
        }
    }

    #[test]
    fn generated_three_partition_tie_break_is_permutation_invariant() {
        let mut entries = vec![(0u64, vec![])];
        let mut checked_dags = 0usize;
        let mut checked_cases = 0usize;

        enumerate_tie_break_dags(&mut entries, 6, &mut checked_dags, &mut checked_cases);

        assert_eq!(checked_dags, 357, "Generated DAG family size changed unexpectedly",);

        assert!(checked_cases > 0, "No generated DAG with at least three tips was audited",);

        eprintln!(
            "Tie-breaking permutation audit: DAGs={}, rule/rank cases={}, six permutations per case, AllAgree + ReverseHash.",
            checked_dags, checked_cases,
        );
    }

    #[test]
    fn rejects_overlapping_partitions() {
        let dag = two_branch_dag();

        let partitions = vec![BTreeSet::from([1]), BTreeSet::from([1, 2])];

        assert_eq!(tie_break(&dag, &partitions, 0, &AllAgree), Err(TieBreakingError::OverlappingPartitions),);
    }

    #[test]
    fn rejects_non_tip_partition_members() {
        let dag = DagSnapshot::new([(0u64, vec![]), (1, vec![0]), (2, vec![1]), (3, vec![0])]).unwrap();

        let partitions = vec![BTreeSet::from([1]), BTreeSet::from([3])];

        assert_eq!(tie_break(&dag, &partitions, 0, &AllAgree), Err(TieBreakingError::NonTipPartition),);
    }
}
