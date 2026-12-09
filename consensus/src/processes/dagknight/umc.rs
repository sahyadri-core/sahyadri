//! Uniform Majority Coverage (UMC) cascade voting.
//!
//! Implements the recursive voting rule described in the DAGKnight paper.
//! The implementation is deliberately pure and deterministic.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    mem::size_of,
    sync::Arc,
};

use super::DagSnapshot;

/// Returns the sign of a voting score.
///
/// A zero score is considered a positive vote.
fn sign(score: i128) -> i8 {
    if score >= 0 {
        1
    } else {
        -1
    }
}

/// Maximum memory estimate retained by one Calculate-Rank invocation.
pub(super) const DEFAULT_UMC_FUTURE_CACHE_BYTES: usize = 2 * 1024 * 1024;

struct CachedUmcFuture<H: Copy + Ord> {
    future: Arc<BTreeSet<H>>,
    estimated_bytes: usize,
}

/// Bounded cache of strict-future sets used by repeated UMC evaluations.
///
/// The cache is invocation-local. `context_id` must identify the same
/// immutable UMC sub-DAG for the entire lifetime of this cache.
/// Calculate-Rank uses its representative block as that identity.
///
/// This cache changes no vote or protocol decision. A miss or eviction
/// recomputes the strict future from the supplied DAG snapshot.
pub(super) struct UmcFutureCache<H: Copy + Ord> {
    max_bytes: usize,
    retained_bytes: usize,
    entries: BTreeMap<(H, H), CachedUmcFuture<H>>,
    insertion_order: VecDeque<(H, H)>,
    hits: u64,
    misses: u64,
}

impl<H: Copy + Ord> UmcFutureCache<H> {
    pub(super) fn new(max_bytes: usize) -> Self {
        Self { max_bytes, retained_bytes: 0, entries: BTreeMap::new(), insertion_order: VecDeque::new(), hits: 0, misses: 0 }
    }

    fn get_or_compute(&mut self, context_id: H, dag: &DagSnapshot<H>, block: H) -> Arc<BTreeSet<H>> {
        let key = (context_id, block);

        if let Some(cached) = self.entries.get(&key).map(|entry| Arc::clone(&entry.future)) {
            self.hits = self.hits.saturating_add(1);
            return cached;
        }

        self.misses = self.misses.saturating_add(1);

        // DagSnapshot::future is inclusive; UMC uses the strict future.
        let mut future = dag.future(block);
        future.remove(&block);

        let future = Arc::new(future);

        // Approximate BTreeSet node overhead. This is a memory-budget
        // estimate only and never participates in consensus decisions.
        let estimated_bytes = size_of::<CachedUmcFuture<H>>()
            .saturating_add(future.len().saturating_mul(size_of::<H>().saturating_add(3 * size_of::<usize>())));

        // Oversized entries are returned to the caller but not retained.
        if estimated_bytes > self.max_bytes {
            return future;
        }

        while self.retained_bytes.saturating_add(estimated_bytes) > self.max_bytes {
            let Some(oldest_key) = self.insertion_order.pop_front() else {
                break;
            };

            if let Some(removed) = self.entries.remove(&oldest_key) {
                self.retained_bytes = self.retained_bytes.saturating_sub(removed.estimated_bytes);
            }
        }

        if self.retained_bytes.saturating_add(estimated_bytes) <= self.max_bytes {
            self.retained_bytes = self.retained_bytes.saturating_add(estimated_bytes);
            self.insertion_order.push_back(key);
            self.entries.insert(key, CachedUmcFuture { future: Arc::clone(&future), estimated_bytes });
        }

        future
    }
}

/// Evaluates Uniform Majority Coverage for a candidate cluster.
///
/// `cluster` must be a subset of the DAG.
///
/// `deficit` is the permitted majority deficit, corresponding to g(k)
/// in the DAGKnight paper.
///
/// Returns:
/// - `Some(1)` when the cluster passes UMC voting.
/// - `Some(-1)` when the cluster fails UMC voting.
/// - `None` when the cluster references an unknown block.
pub fn umc_vote<H: Copy + Ord>(dag: &DagSnapshot<H>, cluster: &BTreeSet<H>, deficit: usize) -> Option<i8> {
    let context_id = dag.genesis()?;
    let mut cache = UmcFutureCache::new(0);

    umc_vote_with_cache(dag, cluster, deficit, context_id, &mut cache)
}

/// UMC evaluation using a caller-owned, bounded strict-future cache.
///
/// `context_id` identifies the immutable UMC sub-DAG. It is deliberately
/// part of the key because different representatives produce different
/// induced contexts even when they contain overlapping block hashes.
pub(super) fn umc_vote_with_cache<H: Copy + Ord>(
    dag: &DagSnapshot<H>,
    cluster: &BTreeSet<H>,
    deficit: usize,
    context_id: H,
    future_cache: &mut UmcFutureCache<H>,
) -> Option<i8> {
    if cluster.iter().any(|block| !dag.contains(*block)) {
        return None;
    }

    let genesis = dag.genesis()?;

    if !cluster.contains(&genesis) {
        return Some(-1);
    }

    let mut votes = BTreeMap::<H, i8>::new();

    // Descendants are evaluated before their ancestors.
    for &block in dag.topological_order().iter().rev() {
        if !cluster.contains(&block) {
            continue;
        }

        let future = future_cache.get_or_compute(context_id, dag, block);

        let mut cluster_future_votes: i128 = 0;
        let mut outside_future_count: i128 = 0;

        for future_block in future.iter().copied() {
            if cluster.contains(&future_block) {
                let vote = *votes.get(&future_block)?;

                cluster_future_votes += vote as i128;
            } else {
                outside_future_count += 1;
            }
        }

        let score = cluster_future_votes - outside_future_count + deficit as i128;

        votes.insert(block, sign(score));
    }

    let mut cluster_votes = 0i128;

    for block in cluster {
        let vote = *votes.get(block)?;
        cluster_votes += vote as i128;
    }

    let outside_count = (dag.topological_order().len() - cluster.len()) as i128;

    Some(sign(cluster_votes - outside_count + deficit as i128))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference_sign(score: i128) -> i8 {
        if score >= 0 {
            1
        } else {
            -1
        }
    }

    // Independent strict-future traversal for the reference oracle.
    // Does not call DagSnapshot::future().
    fn reference_strict_future<H: Copy + Ord>(dag: &DagSnapshot<H>, block: H, context: &BTreeSet<H>) -> BTreeSet<H> {
        let mut result = BTreeSet::new();
        let mut visited = BTreeSet::new();

        let mut stack: Vec<H> = dag.children_of(block).unwrap().iter().copied().collect();

        while let Some(current) = stack.pop() {
            if !visited.insert(current) {
                continue;
            }

            if context.contains(&current) {
                result.insert(current);
            }

            if let Some(children) = dag.children_of(current) {
                stack.extend(children.iter().copied());
            }
        }

        result
    }

    // Direct recursive interpretation of paper Algorithm 6.
    // Used only as a test oracle.
    fn reference_cascade<H: Copy + Ord>(dag: &DagSnapshot<H>, context: &BTreeSet<H>, cluster: &BTreeSet<H>, deficit: usize) -> i8 {
        let mut votes = 0i128;

        for &block in cluster {
            let future = reference_strict_future(dag, block, context);

            let future_cluster: BTreeSet<H> = cluster.intersection(&future).copied().collect();

            votes += reference_cascade(dag, &future, &future_cluster, deficit) as i128;
        }

        reference_sign(votes - (context.len() - cluster.len()) as i128 + deficit as i128)
    }

    fn reference_umc<H: Copy + Ord>(dag: &DagSnapshot<H>, cluster: &BTreeSet<H>, deficit: usize) -> Option<i8> {
        if cluster.iter().any(|block| !dag.contains(*block)) {
            return None;
        }

        let genesis = dag.genesis()?;

        if !cluster.contains(&genesis) {
            return Some(-1);
        }

        let context: BTreeSet<H> = dag.blocks().collect();

        Some(reference_cascade(dag, &context, cluster, deficit))
    }

    #[test]
    fn optimized_umc_matches_recursive_reference_exhaustively() {
        let dag = DagSnapshot::new([(0u64, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![1, 2]), (4, vec![3]), (5, vec![3])]).unwrap();

        let blocks: Vec<u64> = dag.blocks().collect();

        // Test every possible cluster for multiple deficit values.
        for mask in 0usize..(1usize << blocks.len()) {
            let cluster: BTreeSet<u64> =
                blocks.iter().enumerate().filter_map(|(index, block)| ((mask & (1 << index)) != 0).then_some(*block)).collect();

            for deficit in 0..=4 {
                assert_eq!(
                    umc_vote(&dag, &cluster, deficit),
                    reference_umc(&dag, &cluster, deficit),
                    "UMC mismatch: mask={mask}, deficit={deficit}, cluster={cluster:?}"
                );
            }
        }
    }

    fn enumerate_umc_dags(entries: &mut Vec<(u64, Vec<u64>)>, target_blocks: usize, output: &mut Vec<Vec<(u64, Vec<u64>)>>) {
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

            enumerate_umc_dags(entries, target_blocks, output);

            entries.pop();
        }
    }

    #[test]
    fn umc_matches_independent_reference_over_exhaustive_generated_dags() {
        let mut generated_dags = Vec::new();

        for target_blocks in 2..=6 {
            let mut entries = vec![(0u64, vec![])];

            enumerate_umc_dags(&mut entries, target_blocks, &mut generated_dags);
        }

        let mut checked_clusters = 0usize;

        for entries in &generated_dags {
            let dag = DagSnapshot::new(entries.clone()).unwrap();

            let blocks: Vec<u64> = dag.blocks().collect();
            let block_count = blocks.len();

            // Test every possible cluster, including the empty cluster
            // and clusters that do not contain genesis.
            for mask in 0usize..(1usize << block_count) {
                let cluster: BTreeSet<u64> = blocks
                    .iter()
                    .enumerate()
                    .filter_map(|(index, block)| ((mask & (1usize << index)) != 0).then_some(*block))
                    .collect();

                // Test the complete deficit interval up to |G|.
                for deficit in 0..=block_count {
                    let actual = umc_vote(&dag, &cluster, deficit);

                    let expected = reference_umc(&dag, &cluster, deficit);

                    assert_eq!(actual, expected, "UMC mismatch: DAG={:?}, cluster={:?}, deficit={}", entries, cluster, deficit);
                }

                checked_clusters += 1;
            }
        }

        assert!(!generated_dags.is_empty());
        assert!(checked_clusters > 0);

        eprintln!(
            "UMC exhaustive audit: DAGs={}, clusters={}, \
             deficit range=0..=|G|.",
            generated_dags.len(),
            checked_clusters,
        );
    }

    #[test]
    fn bounded_future_cache_matches_uncached_votes_and_reuses_entries() {
        let dag = DagSnapshot::new([(0u64, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![1, 2]), (4, vec![3]), (5, vec![3])]).unwrap();

        let blocks: Vec<u64> = dag.blocks().collect();
        let context_id = 77u64;
        let mut cache = UmcFutureCache::new(DEFAULT_UMC_FUTURE_CACHE_BYTES);

        for mask in 0usize..(1usize << blocks.len()) {
            let cluster: BTreeSet<u64> =
                blocks.iter().enumerate().filter_map(|(index, block)| ((mask & (1usize << index)) != 0).then_some(*block)).collect();

            for deficit in 0..=blocks.len() {
                let expected = umc_vote(&dag, &cluster, deficit);
                let actual = umc_vote_with_cache(&dag, &cluster, deficit, context_id, &mut cache);

                assert_eq!(actual, expected, "Cached UMC mismatch: mask={mask}, deficit={deficit}, cluster={cluster:?}");
            }
        }

        assert!(cache.hits > 0, "Repeated UMC evaluations should reuse strict-future sets");
        assert!(cache.entries.len() > 0);
        assert!(cache.retained_bytes <= cache.max_bytes, "UMC future cache exceeded its configured memory budget");
    }

    fn chain() -> DagSnapshot<u64> {
        DagSnapshot::new([(0, vec![]), (1, vec![0]), (2, vec![1])]).unwrap()
    }

    #[test]
    fn complete_cluster_passes_umc() {
        let dag = chain();
        let cluster = BTreeSet::from([0, 1, 2]);

        assert_eq!(umc_vote(&dag, &cluster, 0), Some(1));
    }

    #[test]
    fn cluster_without_genesis_fails() {
        let dag = chain();
        let cluster = BTreeSet::from([1, 2]);

        assert_eq!(umc_vote(&dag, &cluster, 100), Some(-1));
    }

    #[test]
    fn multiple_genesis_blocks_are_rejected() {
        let dag = DagSnapshot::new([(0u64, vec![]), (1u64, vec![]), (2u64, vec![0, 1])]).unwrap();

        let cluster = BTreeSet::from([0, 1, 2]);

        assert_eq!(umc_vote(&dag, &cluster, 0), None);
    }

    #[test]
    fn unknown_block_is_rejected() {
        let dag = chain();
        let cluster = BTreeSet::from([0, 99]);

        assert_eq!(umc_vote(&dag, &cluster, 0), None);
    }

    #[test]
    fn empty_cluster_fails_without_deficit() {
        let dag = chain();
        let cluster = BTreeSet::new();

        assert_eq!(umc_vote(&dag, &cluster, 0), Some(-1));
    }

    #[test]
    fn deficit_changes_majority_threshold() {
        let dag = chain();
        let cluster = BTreeSet::from([0]);

        assert_eq!(umc_vote(&dag, &cluster, 0), Some(-1));
        assert_eq!(umc_vote(&dag, &cluster, 3), Some(1));
    }
}
