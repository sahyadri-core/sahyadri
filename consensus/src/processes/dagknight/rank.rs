//! DAGKnight Algorithm 3: Calculate-Rank.
//!
//! Representative selection is supplied by the protocol rules because
//! it depends on the chain and agreement relation established by Order-DAG.

use std::collections::BTreeSet;

use super::k_coloring::{k_coloring, ContextualKColoringRules, KColoringError, KColoringRules};
use super::umc::{umc_vote_with_cache, UmcFutureCache, DEFAULT_UMC_FUTURE_CACHE_BYTES};
use super::DagSnapshot;

/// Additional context required by Calculate-Rank.
pub trait RankRules<H: Copy + Ord>: KColoringRules<H> {
    /// Returns reps_G(P), in deterministic order.
    fn representatives(&self, dag: &DagSnapshot<H>, candidates: &BTreeSet<H>) -> Result<Vec<H>, RankError>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RankError {
    UnknownCandidate,
    NoRepresentatives,
    InvalidSubgraph,
    NoSatisfyingRank,
    RankBoundOverflow,
    Coloring(KColoringError),
}

impl<'a, H: Copy + Ord> RankRules<H> for ContextualKColoringRules<'a, H> {
    fn representatives(&self, dag: &DagSnapshot<H>, candidates: &BTreeSet<H>) -> Result<Vec<H>, RankError> {
        ContextualKColoringRules::representatives(self, dag, candidates).map_err(RankError::Coloring)
    }
}

/// DAGKnight deficit function: g(k) = floor(sqrt(k)).
pub fn rank_deficit(k: usize) -> usize {
    // Exact floor(sqrt(k)) using integer arithmetic.
    // Avoid floating-point rounding in consensus decisions.
    if k < 2 {
        return k;
    }

    let mut low = 1usize;
    let mut high = k / 2 + 1;
    let mut result = 1usize;

    while low <= high {
        let mid = low + (high - low) / 2;

        if mid <= k / mid {
            result = mid;
            low = mid + 1;
        } else {
            high = mid - 1;
        }
    }

    result
}

/// Constructs the induced DAG on `included`.
fn induced_subdag<H: Copy + Ord>(dag: &DagSnapshot<H>, included: &BTreeSet<H>) -> Result<DagSnapshot<H>, RankError> {
    let entries = included
        .iter()
        .map(|&block| {
            let parents = dag.parents_of(block).ok_or(RankError::InvalidSubgraph)?;

            let filtered = parents.intersection(included).copied().collect::<Vec<_>>();

            Ok((block, filtered))
        })
        .collect::<Result<Vec<_>, RankError>>()?;

    DagSnapshot::new(entries).map_err(|_| RankError::InvalidSubgraph)
}

/// Calculates the minimum rank satisfying UMC.
///
/// This implementation uses a conservative |G|^2 search cap.
/// The tighter |G| termination bound discussed in the paper is not
/// established for the current K-Colouring/UMC implementation.
/// See `wide_star_proves_linear_rank_bound_insufficient`.
pub fn calculate_rank<H, R>(dag: &DagSnapshot<H>, candidates: &BTreeSet<H>, rules: &R) -> Result<usize, RankError>
where
    H: Copy + Ord,
    R: RankRules<H>,
{
    if candidates.iter().any(|block| !dag.contains(*block)) {
        return Err(RankError::UnknownCandidate);
    }

    let mut representatives = rules.representatives(dag, candidates)?;
    representatives.sort();
    representatives.dedup();

    if representatives.is_empty() {
        return Err(RankError::NoRepresentatives);
    }

    if representatives.iter().any(|block| !dag.contains(*block)) {
        return Err(RankError::UnknownCandidate);
    }

    let all_blocks: BTreeSet<H> = dag.blocks().collect();
    // g(k) = floor(sqrt(k)).
    //
    // Conservative finite bound for this implementation:
    // at k = |G|^2, g(k) = |G|. Since the UMC context contains
    // at most |G| outside blocks and K-Colouring retains the
    // context genesis in its blue set, this deficit is sufficient
    // for UMC to pass.
    //
    // IMPORTANT: The paper's termination discussion claims the
    // tighter bound k = |G|. The generated star-DAG regression
    // demonstrates that the current implementation does not meet
    // that claim. Keep this conservative bound until the discrepancy
    // between Algorithm 3, K-Colouring and UMC is resolved.
    let block_count = all_blocks.len();
    let max_rank = block_count.checked_mul(block_count).ok_or(RankError::RankBoundOverflow)?;

    // Reuse strict-future sets across the k search for each stable
    // representative context. The cache is bounded and invocation-local.
    let mut umc_future_cache = UmcFutureCache::new(DEFAULT_UMC_FUTURE_CACHE_BYTES);

    for k in 0..=max_rank {
        for &representative in &representatives {
            let coloring = match k_coloring(dag, representative, k, false, rules) {
                Ok(result) => result,
                Err(KColoringError::NoEligibleParent) => continue,
                Err(error) => return Err(RankError::Coloring(error)),
            };

            // Paper's future(B) is strict. DagSnapshot::future()
            // includes B itself, so remove B before constructing G\future(B).
            let mut strict_future = dag.future(representative);
            strict_future.remove(&representative);

            let included: BTreeSet<H> = all_blocks.difference(&strict_future).copied().collect();

            let context = induced_subdag(dag, &included)?;

            let cluster: BTreeSet<H> = coloring.blues.intersection(&included).copied().collect();

            if umc_vote_with_cache(&context, &cluster, rank_deficit(k), representative, &mut umc_future_cache) == Some(1) {
                return Ok(k);
            }
        }
    }

    Err(RankError::NoSatisfyingRank)
}

#[cfg(test)]
mod tests {
    use super::super::order_dag::{order_dag, OrderDagDecisions};
    use super::super::umc::umc_vote;
    use super::*;
    use std::cmp::Ordering;
    use std::collections::BTreeMap;

    struct LowestHashDecisions;

    impl OrderDagDecisions<u64> for LowestHashDecisions {
        fn compare_hash(&self, left: &u64, right: &u64) -> Ordering {
            left.cmp(right)
        }
    }

    struct TestRules;

    impl KColoringRules<u64> for TestRules {
        fn agrees(&self, _dag: &DagSnapshot<u64>, _parent: u64, _current: u64) -> Result<bool, KColoringError> {
            Ok(true)
        }

        fn rank(&self, _dag: &DagSnapshot<u64>, _block: u64) -> Result<usize, KColoringError> {
            Ok(0)
        }
    }

    impl RankRules<u64> for TestRules {
        fn representatives(&self, _dag: &DagSnapshot<u64>, candidates: &BTreeSet<u64>) -> Result<Vec<u64>, RankError> {
            Ok(candidates.iter().copied().collect())
        }
    }

    // Independent graph traversal for the uncapped Rank oracle.
    // It does not use DagSnapshot::future() or production induced_subdag().
    fn reference_strict_future(dag: &DagSnapshot<u64>, block: u64) -> BTreeSet<u64> {
        let mut result = BTreeSet::new();
        let mut stack: Vec<u64> = dag.children_of(block).unwrap().iter().copied().collect();

        while let Some(current) = stack.pop() {
            if !result.insert(current) {
                continue;
            }

            if let Some(children) = dag.children_of(current) {
                stack.extend(children.iter().copied());
            }
        }

        result
    }

    fn reference_induced_subdag(dag: &DagSnapshot<u64>, included: &BTreeSet<u64>) -> Result<DagSnapshot<u64>, RankError> {
        let mut entries = Vec::with_capacity(included.len());

        for &block in included {
            let parents = dag.parents_of(block).ok_or(RankError::InvalidSubgraph)?;

            let retained: Vec<u64> = parents.iter().filter(|parent| included.contains(parent)).copied().collect();

            entries.push((block, retained));
        }

        DagSnapshot::new(entries).map_err(|_| RankError::InvalidSubgraph)
    }

    fn reference_sign(score: i128) -> i8 {
        if score >= 0 {
            1
        } else {
            -1
        }
    }

    fn reference_rank_deficit(k: usize) -> usize {
        let mut root = 0usize;

        loop {
            let next = root + 1;

            if next <= k / next {
                root = next;
            } else {
                return root;
            }
        }
    }

    // Direct recursive UMC oracle.
    // It deliberately does not call production umc_vote().
    fn reference_umc_cascade(dag: &DagSnapshot<u64>, context: &BTreeSet<u64>, cluster: &BTreeSet<u64>, deficit: usize) -> i8 {
        assert!(cluster.is_subset(context));

        let mut future_votes = 0i128;

        for &block in cluster {
            let full_future = reference_strict_future(dag, block);

            let future_context: BTreeSet<u64> = full_future.intersection(context).copied().collect();

            let future_cluster: BTreeSet<u64> = cluster.intersection(&future_context).copied().collect();

            future_votes += reference_umc_cascade(dag, &future_context, &future_cluster, deficit) as i128;
        }

        let outside_count = (context.len() - cluster.len()) as i128;

        reference_sign(future_votes - outside_count + deficit as i128)
    }

    fn reference_umc_vote(dag: &DagSnapshot<u64>, cluster: &BTreeSet<u64>, deficit: usize) -> Option<i8> {
        if cluster.iter().any(|block| !dag.contains(*block)) {
            return None;
        }

        let genesis = dag.genesis()?;

        if !cluster.contains(&genesis) {
            return Some(-1);
        }

        let context: BTreeSet<u64> = dag.blocks().collect();

        Some(reference_umc_cascade(dag, &context, cluster, deficit))
    }

    // Uncapped Algorithm 3 oracle:
    // test k=0,1,2,... one by one until UMC accepts.
    //
    // There is intentionally no |G| or |G|^2 search cutoff here.
    fn uncapped_reference_rank<R: RankRules<u64>>(
        dag: &DagSnapshot<u64>,
        candidates: &BTreeSet<u64>,
        rules: &R,
    ) -> Result<usize, RankError> {
        if candidates.iter().any(|block| !dag.contains(*block)) {
            return Err(RankError::UnknownCandidate);
        }

        let mut representatives = rules.representatives(dag, candidates)?;
        representatives.sort();
        representatives.dedup();

        if representatives.is_empty() {
            return Err(RankError::NoRepresentatives);
        }

        if representatives.iter().any(|block| !dag.contains(*block)) {
            return Err(RankError::UnknownCandidate);
        }

        let all_blocks: BTreeSet<u64> = dag.blocks().collect();

        let mut k = 0usize;

        loop {
            for &representative in &representatives {
                let coloring = match k_coloring(dag, representative, k, false, rules) {
                    Ok(result) => result,
                    Err(KColoringError::NoEligibleParent) => continue,
                    Err(error) => return Err(RankError::Coloring(error)),
                };

                let strict_future = reference_strict_future(dag, representative);

                let included: BTreeSet<u64> = all_blocks.difference(&strict_future).copied().collect();

                let context = reference_induced_subdag(dag, &included)?;

                let cluster: BTreeSet<u64> = coloring.blues.intersection(&included).copied().collect();

                if reference_umc_vote(&context, &cluster, reference_rank_deficit(k)) == Some(1) {
                    return Ok(k);
                }
            }

            k = k.checked_add(1).ok_or(RankError::RankBoundOverflow)?;
        }
    }

    // Generate the same rooted, parent-antichain DAG family
    // used by the earlier exhaustive Agreement/K-Colouring audits.
    fn enumerate_rank_oracle_dags(entries: &mut Vec<(u64, Vec<u64>)>, target_blocks: usize, output: &mut Vec<Vec<(u64, Vec<u64>)>>) {
        if entries.len() == target_blocks {
            output.push(entries.clone());
            return;
        }

        let current_dag = DagSnapshot::new(entries.clone()).expect("partial DAG must be valid");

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

            enumerate_rank_oracle_dags(entries, target_blocks, output);

            entries.pop();
        }
    }

    fn chain() -> DagSnapshot<u64> {
        DagSnapshot::new([(0, vec![]), (1, vec![0]), (2, vec![1])]).unwrap()
    }

    #[test]
    fn deficit_function_matches_paper() {
        assert_eq!(rank_deficit(0), 0);
        assert_eq!(rank_deficit(1), 1);
        assert_eq!(rank_deficit(4), 2);
        assert_eq!(rank_deficit(9), 3);
        assert_eq!(rank_deficit(15), 3);
        assert_eq!(rank_deficit(16), 4);
    }

    #[test]
    fn deficit_uses_exact_integer_square_root_for_large_values() {
        let mut values = vec![0usize, 1, 2, 3, 4, 8, 15, 16, 17, usize::MAX - 1, usize::MAX];

        #[cfg(target_pointer_width = "64")]
        values.push((1usize << 53) + 1234);

        for value in values {
            let root = rank_deficit(value);

            if value == 0 {
                assert_eq!(root, 0);
                continue;
            }

            assert!(root > 0);
            assert!(root <= value / root, "root squared must not exceed input: value={value}, root={root}");

            let next = root.checked_add(1).expect("integer square root must be below usize::MAX");

            assert!(next > value / next, "next integer must exceed square root: value={value}, root={root}");
        }

        #[cfg(target_pointer_width = "64")]
        assert_eq!(rank_deficit(usize::MAX), u32::MAX as usize);

        #[cfg(target_pointer_width = "32")]
        assert_eq!(rank_deficit(usize::MAX), u16::MAX as usize);
    }

    #[test]
    fn contextual_rules_calculate_rank_using_definition_four() {
        let dag = chain();

        let chain_parents = BTreeMap::from([(1, 0), (2, 1)]);

        let contextual_ranks = BTreeMap::new();

        let rules = ContextualKColoringRules::new(&dag, &chain_parents, &contextual_ranks);

        let candidates = BTreeSet::from([2]);

        assert_eq!(rules.representatives(&dag, &candidates), Ok(vec![0, 1, 2]),);

        assert!(calculate_rank(&dag, &candidates, &rules).is_ok());
    }

    #[test]
    fn contextual_rank_uses_nested_definition_five_in_outer_conflict() {
        // Inner fork and merge:
        //
        //          0
        //        /   \
        //       1     2
        //       |     |
        //       3     4
        //        \   /
        //          5
        //
        // Outer fork:
        //
        //          5
        //        /   \
        //       6     7
        //
        // The selected chain parent of 5 is 3.
        // Therefore tips 6 and 7 disagree at context genesis 0.
        // Ranking partition {6} must use rank_future(0)(5).

        let full_dag = DagSnapshot::new([
            (0u64, vec![]),
            (1, vec![0]),
            (2, vec![0]),
            (3, vec![1]),
            (4, vec![2]),
            (5, vec![3, 4]),
            (6, vec![5]),
            (7, vec![4]),
        ])
        .unwrap();

        let ordered =
            order_dag(&full_dag, &LowestHashDecisions).unwrap_or_else(|error| panic!("Contextual ORDER-DAG failed: {:?}", error));

        assert_eq!(ordered.chain_parents.get(&5), Some(&3));
        assert_eq!(ordered.chain_parents.get(&6), Some(&5));
        assert_eq!(ordered.chain_parents.get(&7), Some(&4));

        // Recursive ORDER-DAG(past(6)) must preserve the inner
        // conflict rank for block 5 at genesis 0.
        assert_eq!(ordered.contextual_ranks.get(&(5, 0)), Some(&1), "Nested Definition 5 rank for block 5 was not propagated",);

        let outer_round =
            ordered.conflict_rounds.iter().find(|round| round.conflict_point == 0).expect("Expected outer conflict at genesis 0");

        assert_eq!(outer_round.partitions, vec![BTreeSet::from([6u64]), BTreeSet::from([7u64]),],);

        // The inclusive future of genesis 0 is the complete DAG.
        let included = full_dag.future(0);
        let context = induced_subdag(&full_dag, &included).unwrap();

        let rules = ContextualKColoringRules::new(&full_dag, &ordered.chain_parents, &ordered.contextual_ranks);

        // Definition 3: parent 3 agrees with merge block 5;
        // parent 4 disagrees with block 5 in context genesis 0.
        assert_eq!(rules.agrees(&context, 3, 5), Ok(true));
        assert_eq!(rules.agrees(&context, 4, 5), Ok(false));

        // Definition 5: block 5 must retrieve its rank using key (5, 0).
        assert_eq!(rules.rank(&context, 5), Ok(1));

        // Definition 4: the exclusive past of partition {6}
        // contains exactly the blocks on its selected chain branch.
        assert_eq!(rules.representatives(&context, &BTreeSet::from([6])), Ok(vec![1, 3, 5, 6]),);

        assert_eq!(rules.representatives(&context, &BTreeSet::from([7])), Ok(vec![7]),);

        // Prove that K-Colouring really consults Definition 5
        // when it encounters the disagreeing parent of block 5.
        let missing_ranks = BTreeMap::new();
        let missing_rules = ContextualKColoringRules::new(&full_dag, &ordered.chain_parents, &missing_ranks);

        assert!(matches!(k_coloring(&context, 5, 0, false, &missing_rules,), Err(KColoringError::MissingContextualRank)));

        // With the recursively propagated rank present, the same
        // K-Colouring call must succeed.
        assert!(k_coloring(&context, 5, 0, false, &rules,).is_ok(), "K-Colouring failed despite the propagated Definition 5 rank",);

        // Compare bounded production Calculate-Rank against the
        // uncapped oracle using the actual contextual rule set.
        // The oracle independently computes strict future, induced
        // contexts, and recursive UMC; it intentionally reuses the
        // production K-Colouring implementation.
        for partition in &outer_round.partitions {
            let bounded = calculate_rank(&context, partition, &rules)
                .unwrap_or_else(|error| panic!("Contextual Calculate-Rank failed for {:?}: {:?}", partition, error));

            let uncapped = uncapped_reference_rank(&context, partition, &rules)
                .unwrap_or_else(|error| panic!("Uncapped contextual Rank oracle failed for {:?}: {:?}", partition, error));

            assert_eq!(bounded, uncapped, "Bounded and uncapped contextual Rank differ for partition {:?}", partition,);

            eprintln!("CONTEXTUAL RANK: partition={:?}, rank={}, oracle={}", partition, bounded, uncapped);
        }
    }

    #[test]
    fn wide_star_proves_linear_rank_bound_insufficient() {
        let dag = DagSnapshot::new([(0u64, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![0]), (4, vec![0]), (5, vec![0])]).unwrap();

        let representative = 1u64;
        let block_count = dag.blocks().count();

        assert_eq!(block_count, 6);

        let all_blocks: BTreeSet<u64> = dag.blocks().collect();

        // G \ future(r), with future treated as the strict future.
        let mut strict_future = dag.future(representative);
        strict_future.remove(&representative);

        let included: BTreeSet<u64> = all_blocks.difference(&strict_future).copied().collect();

        assert_eq!(included, all_blocks);

        let context = induced_subdag(&dag, &included).unwrap();

        // At k = |G| = 6, K-Colouring selects only the genesis.
        let linear_coloring = k_coloring(&dag, representative, block_count, false, &TestRules).unwrap();

        let expected_cluster = BTreeSet::from([0u64]);

        assert_eq!(linear_coloring.blues, expected_cluster);

        let linear_deficit = rank_deficit(block_count);

        assert_eq!(linear_deficit, 2);

        assert_eq!(
            umc_vote(&context, &linear_coloring.blues, linear_deficit),
            Some(-1),
            "The paper's linear k=|G| bound does not pass UMC on this star DAG."
        );

        // At k=25, g(k)=5, enough to offset the five blocks
        // outside the genesis-only cluster.
        let passing_k = 25usize;

        assert_eq!(rank_deficit(passing_k), 5);

        let passing_coloring = k_coloring(&dag, representative, passing_k, false, &TestRules).unwrap();

        assert_eq!(passing_coloring.blues, expected_cluster);

        assert_eq!(umc_vote(&context, &passing_coloring.blues, rank_deficit(passing_k),), Some(1),);

        // Verify that Calculate-Rank observes the same first passing k.
        assert_eq!(calculate_rank(&dag, &BTreeSet::from([representative]), &TestRules,), Ok(passing_k),);
    }

    #[test]
    fn calculates_rank_for_wide_star_dag() {
        let dag = DagSnapshot::new([(0u64, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![0]), (4, vec![0]), (5, vec![0])]).unwrap();

        let candidates = BTreeSet::from([1]);

        // Five sibling blocks lie outside the representative's
        // blue cluster. UMC needs deficit 5, so floor(sqrt(k)) >= 5.
        assert_eq!(rank_deficit(24), 4);
        assert_eq!(rank_deficit(25), 5);

        assert_eq!(calculate_rank(&dag, &candidates, &TestRules), Ok(25),);
    }

    #[test]
    fn calculates_rank_for_simple_chain() {
        let dag = chain();
        let candidates = BTreeSet::from([2]);

        assert_eq!(calculate_rank(&dag, &candidates, &TestRules), Ok(1));
    }

    #[test]
    fn uncapped_rank_matches_bruteforce_oracle_over_407_dags() {
        let mut generated_dags = Vec::new();

        for target_blocks in 2..=6 {
            let mut entries = vec![(0u64, vec![])];

            enumerate_rank_oracle_dags(&mut entries, target_blocks, &mut generated_dags);
        }

        assert_eq!(generated_dags.len(), 407, "Generated DAG family changed unexpectedly.");

        let mut candidate_sets_checked = 0usize;

        let mut maximum_observed_rank = 0usize;
        let mut maximum_rank_dag_size = 0usize;
        let mut maximum_rank_cap = 0usize;

        let mut maximum_ratio = 0.0f64;
        let mut maximum_ratio_rank = 0usize;
        let mut maximum_ratio_dag_size = 0usize;
        let mut maximum_ratio_cap = 0usize;

        for entries in &generated_dags {
            let dag = DagSnapshot::new(entries.clone()).unwrap();

            let block_count = dag.blocks().count();
            let cap = block_count.checked_mul(block_count).expect("small generated DAG cap cannot overflow");

            let tips = dag.tips();

            for mask in 1usize..(1usize << tips.len()) {
                let candidates: BTreeSet<u64> =
                    tips.iter().enumerate().filter_map(|(index, tip)| ((mask & (1usize << index)) != 0).then_some(*tip)).collect();

                // Independent, uncapped, sequential search.
                let oracle_rank = uncapped_reference_rank(&dag, &candidates, &TestRules).unwrap_or_else(|error| {
                    panic!(
                        "Uncapped oracle failed: DAG={:?}, \
                         candidates={:?}, error={:?}",
                        entries, candidates, error
                    )
                });

                // Production Rank implementation with its finite cap.
                let implementation_rank = calculate_rank(&dag, &candidates, &TestRules);

                assert_eq!(
                    implementation_rank,
                    Ok(oracle_rank),
                    "Rank/oracle mismatch: DAG={:?}, candidates={:?}",
                    entries,
                    candidates
                );

                assert!(
                    oracle_rank <= cap,
                    "Uncapped oracle exceeded |G|^2: rank={}, \
                     |G|={}, cap={}, DAG={:?}, candidates={:?}",
                    oracle_rank,
                    block_count,
                    cap,
                    entries,
                    candidates
                );

                let ratio = oracle_rank as f64 / cap as f64;

                if oracle_rank > maximum_observed_rank {
                    maximum_observed_rank = oracle_rank;
                    maximum_rank_dag_size = block_count;
                    maximum_rank_cap = cap;
                }

                if ratio > maximum_ratio {
                    maximum_ratio = ratio;
                    maximum_ratio_rank = oracle_rank;
                    maximum_ratio_dag_size = block_count;
                    maximum_ratio_cap = cap;
                }

                candidate_sets_checked += 1;
            }
        }

        assert!(candidate_sets_checked > 0);

        eprintln!(
            "RANK UNCAPED ORACLE: DAGs={} candidate_sets={} \
             max_observed_rank={} at |G|={} cap={} \
             max_rank_ratio={:.6} ({:.2}%) \
             ratio_case_rank={} ratio_case_|G|={} ratio_case_cap={}",
            generated_dags.len(),
            candidate_sets_checked,
            maximum_observed_rank,
            maximum_rank_dag_size,
            maximum_rank_cap,
            maximum_ratio,
            maximum_ratio * 100.0,
            maximum_ratio_rank,
            maximum_ratio_dag_size,
            maximum_ratio_cap,
        );
    }

    #[test]
    fn rejects_unknown_candidate() {
        let dag = chain();
        let candidates = BTreeSet::from([99]);

        assert_eq!(calculate_rank(&dag, &candidates, &TestRules), Err(RankError::UnknownCandidate));
    }
}
