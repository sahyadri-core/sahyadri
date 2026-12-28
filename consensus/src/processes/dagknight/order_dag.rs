//! DAGKnight Algorithm 2: KNIGHT DAG ordering.
//!
//! Implements recursive per-tip ordering, chain-parent construction,
//! latest common chain ancestor discovery, conflict partitioning,
//! rank-based elimination, and final DAG ordering.
//!
//! Calculate-Rank (Algorithm 3) and Tie-Breaking (Algorithm 4) are
//! exposed through `OrderDagDecisions`. Its default implementations
//! invoke the paper-defined Rank/UMC and Tie-Breaking/K-Colouring
//! routines; protocol-specific implementations may override them.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::mem::size_of;
use std::sync::{Arc, Mutex};

use super::DagSnapshot;
use super::k_coloring::{ContextualKColoringRules, KColoringError, KColoringRules};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OrderDagError {
    InvalidDag,
    MissingGenesis,
    InvalidChainParent,
    MissingChainParent,
    NoCommonChainAncestor,
    InvalidPartition,
    InvalidTieBreakSelection,
    InvalidFinalOrdering,
    ConflictingContextualRank,
    Rank(super::rank::RankError),
    TieBreaking(super::tie_breaking::TieBreakingError),
}

/// One conflict-resolution iteration in Algorithm 2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConflictRound<H: Copy + Ord> {
    pub conflict_point: H,
    pub partitions: Vec<BTreeSet<H>>,
    pub ranks: Vec<usize>,
    /// Minimum rank among all partitions in this conflict iteration.
    pub minimum_rank: usize,
    pub selected_partition: BTreeSet<H>,
}

/// Result of ORDER-DAG(G).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderDagResult<H: Copy + Ord> {
    /// The single selected tip of the input DAG.
    pub selected_tip: H,

    /// Complete deterministic ordering of the input DAG.
    pub order: Vec<H>,

    /// Mapping: block -> selected chain-parent.
    /// Genesis has no entry.
    pub chain_parents: BTreeMap<H, H>,

    /// Conflict rounds executed by this invocation.
    pub conflict_rounds: Vec<ConflictRound<H>>,

    /// Definition 5: (block B, conflict point g) -> rank_future(g)(B).
    pub contextual_ranks: BTreeMap<(H, H), usize>,
}

/// Observable counters for the optional recursive ORDER-DAG cache.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OrderDagCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub entries: usize,
    pub retained_bytes: usize,
}

/// One cached recursive ordering result.
struct CachedOrderDagResult<H: Copy + Ord> {
    result: Arc<OrderDagResult<H>>,
    estimated_bytes: usize,
}

struct OrderDagCacheState<H: Copy + Ord> {
    retained_bytes: usize,
    entries: BTreeMap<(H, H), CachedOrderDagResult<H>>,
    insertion_order: VecDeque<(H, H)>,
    hits: u64,
    misses: u64,
    evictions: u64,
}

/// Thread-safe, FIFO-bounded cache of immutable recursive past-order results.
///
/// The mutex protects only cache metadata and Arc lookups/inserts. ORDER-DAG
/// computation always runs after releasing the cache lock.
///
/// The byte budget estimates memory owned by cache entries. Results already
/// cloned by in-flight workers may remain alive briefly after eviction.
pub struct OrderDagCache<H: Copy + Ord> {
    max_bytes: usize,
    state: Mutex<OrderDagCacheState<H>>,
}

impl<H: Copy + Ord> OrderDagCache<H> {
    /// Creates a cache with an approximate retained-result memory budget.
    /// Use zero to disable cross-call caching.
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            state: Mutex::new(OrderDagCacheState {
                retained_bytes: 0,
                entries: BTreeMap::new(),
                insertion_order: VecDeque::new(),
                hits: 0,
                misses: 0,
                evictions: 0,
            }),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, OrderDagCacheState<H>> {
        // Cache corruption must not panic consensus workers. A poisoned cache
        // lock is recovered; misses still fall back to full computation.
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Returns cache counters and current retained-memory estimate.
    pub fn stats(&self) -> OrderDagCacheStats {
        let state = self.lock_state();
        OrderDagCacheStats {
            hits: state.hits,
            misses: state.misses,
            evictions: state.evictions,
            entries: state.entries.len(),
            retained_bytes: state.retained_bytes,
        }
    }

    /// Clears every cached result and resets counters.
    pub fn clear(&self) {
        let mut state = self.lock_state();
        state.entries.clear();
        state.insertion_order.clear();
        state.retained_bytes = 0;
        state.hits = 0;
        state.misses = 0;
        state.evictions = 0;
    }

    fn get(&self, genesis: H, tip: H) -> Option<Arc<OrderDagResult<H>>> {
        let mut state = self.lock_state();
        let result = state.entries.get(&(genesis, tip)).map(|entry| Arc::clone(&entry.result));
        match result {
            Some(result) => {
                state.hits = state.hits.saturating_add(1);
                Some(result)
            }
            None => {
                state.misses = state.misses.saturating_add(1);
                None
            }
        }
    }

    fn insert(&self, genesis: H, tip: H, result: Arc<OrderDagResult<H>>) {
        if self.max_bytes == 0 {
            return;
        }

        let key = (genesis, tip);
        let estimated_bytes = result.estimated_size_bytes().saturating_add(size_of::<CachedOrderDagResult<H>>());

        // Do not evict useful entries for a result that cannot fit.
        if estimated_bytes > self.max_bytes {
            return;
        }

        let mut state = self.lock_state();

        // A concurrent worker may already have populated this key.
        if state.entries.contains_key(&key) {
            return;
        }

        while state.retained_bytes.saturating_add(estimated_bytes) > self.max_bytes {
            let Some(oldest_key) = state.insertion_order.pop_front() else {
                break;
            };
            if let Some(removed) = state.entries.remove(&oldest_key) {
                state.retained_bytes = state.retained_bytes.saturating_sub(removed.estimated_bytes);
                state.evictions = state.evictions.saturating_add(1);
            }
        }

        if state.retained_bytes.saturating_add(estimated_bytes) > self.max_bytes {
            return;
        }

        state.retained_bytes = state.retained_bytes.saturating_add(estimated_bytes);
        state.insertion_order.push_back(key);
        state.entries.insert(key, CachedOrderDagResult { result, estimated_bytes });
    }
}

impl<H: Copy + Ord> OrderDagResult<H> {
    /// Estimates heap memory retained by this result.
    ///
    /// Includes nested BTreeMap/BTreeSet node overhead approximately.
    /// Used only for cache budgeting, never consensus decisions.
    fn estimated_size_bytes(&self) -> usize {
        let node_overhead = 3 * size_of::<usize>();
        let mut bytes = size_of::<Self>();

        bytes = bytes.saturating_add(self.order.capacity().saturating_mul(size_of::<H>()));

        bytes = bytes.saturating_add(self.chain_parents.len().saturating_mul(size_of::<(H, H)>() + node_overhead));

        bytes = bytes.saturating_add(self.contextual_ranks.len().saturating_mul(size_of::<((H, H), usize)>() + node_overhead));

        bytes = bytes.saturating_add(self.conflict_rounds.capacity().saturating_mul(size_of::<ConflictRound<H>>()));

        for round in &self.conflict_rounds {
            bytes = bytes.saturating_add(round.ranks.capacity().saturating_mul(size_of::<usize>()));

            bytes = bytes.saturating_add(round.partitions.capacity().saturating_mul(size_of::<BTreeSet<H>>()));

            for partition in &round.partitions {
                bytes = bytes.saturating_add(partition.len().saturating_mul(size_of::<H>() + node_overhead));
            }

            bytes = bytes.saturating_add(round.selected_partition.len().saturating_mul(size_of::<H>() + node_overhead));
        }

        bytes
    }
}

/// Protocol-specific decisions required by Algorithm 2.
///
/// The rank and tie-breaking methods receive the chain-parent map
/// constructed by recursive ORDER-DAG calls.
///
/// `compare_hash` must compare the protocol's canonical block hashes.
/// Do not assume an arbitrary block identifier's Ord implementation
/// is equivalent to hash ordering.
pub trait OrderDagDecisions<H: Copy + Ord> {
    /// Algorithm 3: Calculate-Rank(P, G).
    ///
    /// Default implementation uses the paper-defined contextual
    /// agreement, Definition 4 representatives, Definition 5 ranks,
    /// K-Colouring and UMC voting.
    fn calculate_rank(
        &self,
        full_dag: &DagSnapshot<H>,
        context: &DagSnapshot<H>,
        candidates: &BTreeSet<H>,
        chain_parents: &BTreeMap<H, H>,
        contextual_ranks: &BTreeMap<(H, H), usize>,
    ) -> Result<usize, OrderDagError> {
        let rules = super::k_coloring::ContextualKColoringRules::new(full_dag, chain_parents, contextual_ranks);

        super::rank::calculate_rank(context, candidates, &rules).map_err(OrderDagError::Rank)
    }

    /// Algorithm 4: paper-defined virtual-block tie-breaking.
    fn tie_break(
        &self,
        full_dag: &DagSnapshot<H>,
        context: &DagSnapshot<H>,
        tied_partitions: &[BTreeSet<H>],
        mutual_rank: usize,
        chain_parents: &BTreeMap<H, H>,
        contextual_ranks: &BTreeMap<(H, H), usize>,
    ) -> Result<BTreeSet<H>, OrderDagError>
    where
        Self: Sized,
    {
        let inner = ContextualKColoringRules::new(full_dag, chain_parents, contextual_ranks);

        let rules = OrderDagTieBreakRules { inner, decisions: self };

        let outcome =
            super::tie_breaking::tie_break(context, tied_partitions, mutual_rank, &rules).map_err(OrderDagError::TieBreaking)?;

        Ok(outcome.winning_partition)
    }

    /// Canonical hash ordering used by final anticone ordering.
    fn compare_hash(&self, left: &H, right: &H) -> Ordering;
}

/// Executes Algorithm 2 over `dag`.
///
/// The past-order cache is keyed by the block whose strict past is
/// being ordered. The strict past of a block is independent of which
/// descendant caused that recursive computation.
/// Adapter forwarding paper-defined rules and canonical hash ordering.
struct OrderDagTieBreakRules<'a, H: Copy + Ord, D: OrderDagDecisions<H>> {
    inner: ContextualKColoringRules<'a, H>,
    decisions: &'a D,
}

impl<'a, H, D> KColoringRules<H> for OrderDagTieBreakRules<'a, H, D>
where
    H: Copy + Ord,
    D: OrderDagDecisions<H>,
{
    fn agrees(&self, dag: &DagSnapshot<H>, parent: H, current: H) -> Result<bool, KColoringError> {
        self.inner.agrees(dag, parent, current)
    }

    fn rank(&self, dag: &DagSnapshot<H>, block: H) -> Result<usize, KColoringError> {
        self.inner.rank(dag, block)
    }

    fn rank_for_disagreeing_parent(&self, dag: &DagSnapshot<H>, parent: H, block: H) -> Result<usize, KColoringError> {
        self.inner.rank_for_disagreeing_parent(dag, parent, block)
    }

    fn compare_hash(&self, left: &H, right: &H) -> Ordering {
        self.decisions.compare_hash(left, right)
    }
}

pub fn order_dag<H, D>(dag: &DagSnapshot<H>, decisions: &D) -> Result<OrderDagResult<H>, OrderDagError>
where
    H: Copy + Ord,
    D: OrderDagDecisions<H>,
{
    // Preserve the original uncached API. Callers that own a reusable
    // cache can use order_dag_with_cache instead.
    let cache = OrderDagCache::new(0);
    order_dag_with_cache(dag, decisions, &cache)
}

/// Executes ORDER-DAG using a bounded cache of recursive past-order results.
///
/// Cache entries represent ORDER-DAG(past(B)), keyed by (genesis, B).
///
/// SAFETY CONTRACT:
/// - Reuse a cache only with the same canonical OrderDagDecisions rules.
/// - Reuse it only within one immutable original-parent topology domain.
/// - Clear it when changing network/genesis or protocol ordering rules.
///
/// Cache misses and evictions always fall back to the complete algorithm.
/// Cache state therefore affects performance, never consensus output.
pub fn order_dag_with_cache<H, D>(
    dag: &DagSnapshot<H>,
    decisions: &D,
    cache: &OrderDagCache<H>,
) -> Result<OrderDagResult<H>, OrderDagError>
where
    H: Copy + Ord,
    D: OrderDagDecisions<H>,
{
    if dag.blocks().next().is_none() {
        return Err(OrderDagError::InvalidDag);
    }

    let context_genesis = unique_genesis(dag)?;
    let mut past_order_cache = BTreeMap::<H, Arc<OrderDagResult<H>>>::new();

    order_dag_inner(dag, decisions, &mut past_order_cache, cache, context_genesis, None)
}

/// Executes ORDER-DAG for a prepared virtual candidate whose root hash is an
/// ephemeral adapter rather than a committed block identity.
///
/// The DAG must have exactly one tip. That tip's strict-past result is always
/// recomputed and is never read from or written to the reusable cache. Results
/// for real ancestors remain cacheable, preserving the intended optimization.
pub fn order_dag_with_cache_for_ephemeral_candidate<H, D>(
    dag: &DagSnapshot<H>,
    decisions: &D,
    cache: &OrderDagCache<H>,
) -> Result<OrderDagResult<H>, OrderDagError>
where
    H: Copy + Ord,
    D: OrderDagDecisions<H>,
{
    if dag.blocks().next().is_none() {
        return Err(OrderDagError::InvalidDag);
    }

    let context_genesis = unique_genesis(dag)?;
    let tips = dag.tips();
    if tips.len() != 1 {
        return Err(OrderDagError::InvalidDag);
    }

    let ephemeral_tip = tips[0];
    let mut past_order_cache = BTreeMap::<H, Arc<OrderDagResult<H>>>::new();

    order_dag_inner(dag, decisions, &mut past_order_cache, cache, context_genesis, Some(ephemeral_tip))
}

fn order_dag_inner<H, D>(
    dag: &DagSnapshot<H>,
    decisions: &D,
    past_order_cache: &mut BTreeMap<H, Arc<OrderDagResult<H>>>,
    reusable_cache: &OrderDagCache<H>,
    context_genesis: H,
    uncached_tip: Option<H>,
) -> Result<OrderDagResult<H>, OrderDagError>
where
    H: Copy + Ord,
    D: OrderDagDecisions<H>,
{
    let block_count = dag.block_count();

    if block_count == 0 {
        return Err(OrderDagError::InvalidDag);
    }

    // The top-level caller validated the unique genesis. Every
    // recursively constructed strict-past DAG retains that same root.
    let genesis = context_genesis;

    // Algorithm 2, lines 2-3.
    if block_count == 1 {
        return Ok(OrderDagResult {
            selected_tip: genesis,
            order: vec![genesis],
            chain_parents: BTreeMap::new(),
            conflict_rounds: Vec::new(),
            contextual_ranks: BTreeMap::new(),
        });
    }

    let tips = dag.tips();

    if tips.is_empty() {
        return Err(OrderDagError::InvalidDag);
    }

    let t_order_total = std::time::Instant::now();
    let tip_count = tips.len();
    let mut t_rank_ms = 0.0f64;
    let mut t_tie_ms = 0.0f64;
    let mut cache_hits = 0usize;
    let mut cache_misses = 0usize;

    let mut chain_parents = BTreeMap::<H, H>::new();
    let mut contextual_ranks = BTreeMap::<(H, H), usize>::new();
    let mut tip_orders = BTreeMap::<H, Vec<H>>::new();
    let t_past = std::time::Instant::now();

    // Algorithm 2, lines 4-5:
    // Recursively order the strict past of every tip.
    for &tip in &tips {
        let past_result = if let Some(cached) = past_order_cache.get(&tip) {
            Arc::clone(cached)
        } else {
            let result = if uncached_tip == Some(tip) {
                // The synthetic virtual tip can be reused for a different
                // parent set. Never reuse or retain its strict-past result.
                let past_dag = strict_past_subdag(dag, tip)?;
                Arc::new(order_dag_inner(&past_dag, decisions, past_order_cache, reusable_cache, context_genesis, None)?)
            } else {
                match reusable_cache.get(genesis, tip) {
                    Some(cached) => { cache_hits += 1; cached }
                    None => { cache_misses += 1;
                        let past_dag = strict_past_subdag(dag, tip)?;
                        let computed =
                            Arc::new(order_dag_inner(&past_dag, decisions, past_order_cache, reusable_cache, context_genesis, None)?);
                        reusable_cache.insert(genesis, tip, Arc::clone(&computed));
                        computed
                    }
                }
            };

            past_order_cache.insert(tip, Arc::clone(&result));
            result
        };

        let selected_parent = past_result.selected_tip;

        // The selected tip of strict-past(B) must be an actual
        // immediate parent of B.
        let is_parent = dag.parents_of(tip).map_or(false, |parents| parents.contains(&selected_parent));

        if !is_parent {
            return Err(OrderDagError::InvalidChainParent);
        }

        merge_contextual_ranks(&mut contextual_ranks, past_result.contextual_ranks.clone())?;

        for round in &past_result.conflict_rounds {
            record_contextual_rank(&mut contextual_ranks, (tip, round.conflict_point), round.minimum_rank)?;
        }

        merge_chain_parents(&mut chain_parents, past_result.chain_parents.clone())?;

        if chain_parents.insert(tip, selected_parent).is_some() {
            return Err(OrderDagError::InvalidChainParent);
        }

        tip_orders.insert(tip, past_result.order.clone());
    }

    // Every non-genesis block must have exactly one chain-parent.
    if chain_parents.len() != block_count - 1 {
        return Err(OrderDagError::MissingChainParent);
    }

    let t_past_ms = t_past.elapsed().as_secs_f64() * 1000.0;
    let mut remaining: BTreeSet<H> = tips.into_iter().collect();
    let mut conflict_rounds = Vec::new();

    // Algorithm 2, lines 7-13.
    while remaining.len() > 1 {
        let conflict_point = latest_common_chain_ancestor(&remaining, &chain_parents, genesis)?;

        let partitions = partition_by_chain_successor(&remaining, conflict_point, &chain_parents)?;

        if partitions.len() < 2 {
            return Err(OrderDagError::InvalidPartition);
        }

        // future_G(g) is constructed as an induced inclusive-future
        // DAG, retaining g as the context genesis.
        let future_blocks = dag.future(conflict_point);

        if !future_blocks.contains(&conflict_point) {
            return Err(OrderDagError::InvalidDag);
        }

        let future_context = induced_subdag(dag, &future_blocks)?;

        // Calculate the rank of every maximal agreeing partition.
        let mut ranked_partitions = Vec::with_capacity(partitions.len());

        let t_r = std::time::Instant::now();
        for partition in &partitions {
            let rank = decisions.calculate_rank(dag, &future_context, partition, &chain_parents, &contextual_ranks)?;

            ranked_partitions.push((partition.clone(), rank));
        }
        t_rank_ms += t_r.elapsed().as_secs_f64() * 1000.0;

        let minimum_rank = ranked_partitions.iter().map(|(_, rank)| *rank).min().ok_or(OrderDagError::InvalidPartition)?;

        let tied_partitions: Vec<BTreeSet<H>> =
            ranked_partitions.iter().filter_map(|(partition, rank)| (*rank == minimum_rank).then_some(partition.clone())).collect();

        // Algorithm 2, line 13.
        let selected_partition = if tied_partitions.len() == 1 {
            tied_partitions[0].clone()
        } else {
            {
                let t_t = std::time::Instant::now();
                let res = decisions.tie_break(dag, &future_context, &tied_partitions, minimum_rank, &chain_parents, &contextual_ranks)?;
                t_tie_ms += t_t.elapsed().as_secs_f64() * 1000.0;
                res
            }
        };

        if !tied_partitions.contains(&selected_partition) {
            return Err(OrderDagError::InvalidTieBreakSelection);
        }

        conflict_rounds.push(ConflictRound {
            conflict_point,
            partitions,
            ranks: ranked_partitions.iter().map(|(_, rank)| *rank).collect(),
            minimum_rank,
            selected_partition: selected_partition.clone(),
        });

        // Eliminate losing partitions.
        remaining = selected_partition;
    }

    let selected_tip = *remaining.iter().next().ok_or(OrderDagError::InvalidPartition)?;

    // Algorithm 2, line 15:
    // order_p || p || anticone(p).
    let mut final_order = tip_orders.remove(&selected_tip).ok_or(OrderDagError::InvalidFinalOrdering)?;

    final_order.push(selected_tip);

    let selected_anticone: BTreeSet<H> = dag.anticone(selected_tip).into_iter().collect();

    let hash_topological_order = hash_based_topological_order(dag, &selected_anticone, decisions)?;

    final_order.extend(hash_topological_order);

    validate_final_order(dag, &final_order)?;

    let total_ms = t_order_total.elapsed().as_secs_f64() * 1000.0;
    if total_ms > 500.0 {
        log::info!(
            "ASHWA_ORDER_TIMING blocks={} tips={} rounds={} hits={} misses={} past={:.1}ms rank={:.1}ms tie={:.1}ms total={:.1}ms",
            block_count, tip_count, conflict_rounds.len(), cache_hits, cache_misses, t_past_ms, t_rank_ms, t_tie_ms, total_ms
        );
    }
    Ok(OrderDagResult { selected_tip, order: final_order, chain_parents, conflict_rounds, contextual_ranks })
}

/// Finds the unique genesis and verifies that every block descends
/// from it in the DAG topology.
fn unique_genesis<H: Copy + Ord>(dag: &DagSnapshot<H>) -> Result<H, OrderDagError> {
    let roots: Vec<H> = dag.blocks().filter(|&block| dag.parents_of(block).map_or(false, |parents| parents.is_empty())).collect();

    if roots.len() != 1 {
        return Err(OrderDagError::MissingGenesis);
    }

    // DagSnapshot::new has already established:
    // - every referenced parent exists in the snapshot;
    // - the graph is acyclic.
    //
    // Every finite acyclic DAG component has at least one root.
    // Therefore, exactly one root guarantees that every block
    // belongs to that root's descendant component. Re-traversing
    // the complete past of every block is unnecessary.
    Ok(roots[0])
}

/// Builds the induced strict past of `block`.
///
/// DagSnapshot::past() is inclusive, while Algorithm 2 recursively
/// orders past(B) without B itself.
fn strict_past_subdag<H: Copy + Ord>(dag: &DagSnapshot<H>, block: H) -> Result<DagSnapshot<H>, OrderDagError> {
    if !dag.contains(block) {
        return Err(OrderDagError::InvalidDag);
    }

    let mut included = dag.past(block);
    included.remove(&block);

    if included.is_empty() {
        return Err(OrderDagError::MissingGenesis);
    }

    // Move the computed block set into an Arc-backed view. The parent and
    // child adjacency maps are shared; only child iteration is filtered.
    let included = Arc::new(included);

    if let Some(subdag) = dag.induced_parent_closed(Arc::clone(&included)) {
        return Ok(subdag);
    }

    induced_subdag(dag, included.as_ref())
}

/// Builds an induced DAG on `included`, filtering parents outside it.
fn induced_subdag<H: Copy + Ord>(dag: &DagSnapshot<H>, included: &BTreeSet<H>) -> Result<DagSnapshot<H>, OrderDagError> {
    let entries = included
        .iter()
        .map(|&block| {
            let parents = dag.parents_of(block).ok_or(OrderDagError::InvalidDag)?;

            let retained_parents = parents.iter().filter(|parent| included.contains(parent)).copied().collect::<Vec<_>>();

            Ok((block, retained_parents))
        })
        .collect::<Result<Vec<_>, OrderDagError>>()?;

    DagSnapshot::new(entries).map_err(|_| OrderDagError::InvalidDag)
}

/// Records rank_future(g)(B), rejecting conflicting duplicate values.
fn record_contextual_rank<H: Copy + Ord>(target: &mut BTreeMap<(H, H), usize>, key: (H, H), rank: usize) -> Result<(), OrderDagError> {
    match target.get(&key) {
        Some(existing) if *existing != rank => Err(OrderDagError::ConflictingContextualRank),
        Some(_) => Ok(()),
        None => {
            target.insert(key, rank);
            Ok(())
        }
    }
}

/// Merges contextual ranks discovered by recursive ORDER-DAG calls.
fn merge_contextual_ranks<H: Copy + Ord>(
    target: &mut BTreeMap<(H, H), usize>,
    incoming: BTreeMap<(H, H), usize>,
) -> Result<(), OrderDagError> {
    for (key, rank) in incoming {
        record_contextual_rank(target, key, rank)?;
    }

    Ok(())
}

fn merge_chain_parents<H: Copy + Ord>(target: &mut BTreeMap<H, H>, incoming: BTreeMap<H, H>) -> Result<(), OrderDagError> {
    for (block, parent) in incoming {
        match target.get(&block) {
            Some(existing) if *existing != parent => {
                return Err(OrderDagError::InvalidChainParent);
            }
            Some(_) => {}
            None => {
                target.insert(block, parent);
            }
        }
    }

    Ok(())
}

/// Returns the chain-parent path of a block in paper order:
/// newest ancestor first, genesis last. The block itself is excluded.
fn chain_ancestors<H: Copy + Ord>(block: H, chain_parents: &BTreeMap<H, H>, genesis: H) -> Result<Vec<H>, OrderDagError> {
    let mut current = block;
    let mut visited = BTreeSet::new();
    let mut path = Vec::new();

    while let Some(&parent) = chain_parents.get(&current) {
        if !visited.insert(parent) {
            return Err(OrderDagError::InvalidChainParent);
        }

        path.push(parent);
        current = parent;
    }

    if path.last() != Some(&genesis) {
        return Err(OrderDagError::MissingChainParent);
    }

    Ok(path)
}

/// Finds the latest common chain ancestor of all remaining tips.
fn latest_common_chain_ancestor<H: Copy + Ord>(
    tips: &BTreeSet<H>,
    chain_parents: &BTreeMap<H, H>,
    genesis: H,
) -> Result<H, OrderDagError> {
    let first_tip = *tips.iter().next().ok_or(OrderDagError::InvalidPartition)?;

    let first_path = chain_ancestors(first_tip, chain_parents, genesis)?;

    let mut other_paths = Vec::new();

    for &tip in tips.iter().skip(1) {
        other_paths.push(chain_ancestors(tip, chain_parents, genesis)?);
    }

    // Paths are newest-to-oldest, so the first common element
    // encountered is the latest common chain ancestor.
    for candidate in first_path {
        if other_paths.iter().all(|path| path.contains(&candidate)) {
            return Ok(candidate);
        }
    }

    Err(OrderDagError::NoCommonChainAncestor)
}

/// Finds the first chain descendant after `ancestor` on `tip`'s
/// chain-parent path.
fn chain_successor_after<H: Copy + Ord>(ancestor: H, tip: H, chain_parents: &BTreeMap<H, H>) -> Result<H, OrderDagError> {
    let mut current = tip;
    let mut visited = BTreeSet::new();

    loop {
        if !visited.insert(current) {
            return Err(OrderDagError::InvalidChainParent);
        }

        let parent = *chain_parents.get(&current).ok_or(OrderDagError::MissingChainParent)?;

        if parent == ancestor {
            return Ok(current);
        }

        current = parent;
    }
}

/// Algorithm 2, line 9:
/// Partition tips by their first chain successor after the conflict point.
fn partition_by_chain_successor<H: Copy + Ord>(
    tips: &BTreeSet<H>,
    conflict_point: H,
    chain_parents: &BTreeMap<H, H>,
) -> Result<Vec<BTreeSet<H>>, OrderDagError> {
    let mut groups = BTreeMap::<H, BTreeSet<H>>::new();

    for &tip in tips {
        let successor = chain_successor_after(conflict_point, tip, chain_parents)?;

        groups.entry(successor).or_default().insert(tip);
    }

    Ok(groups.into_values().collect())
}

/// Deterministic Kahn topological sort with protocol hash ordering
/// among blocks that are simultaneously ready.
fn hash_based_topological_order<H, D>(dag: &DagSnapshot<H>, included: &BTreeSet<H>, decisions: &D) -> Result<Vec<H>, OrderDagError>
where
    H: Copy + Ord,
    D: OrderDagDecisions<H>,
{
    // Algorithm 2 requires bottom-up topological ordering of
    // anticone(selected_tip), not the entire DAG.
    //
    // Dependencies outside this induced sub-DAG must not delay
    // otherwise-ready anticone blocks.
    let mut indegree = BTreeMap::<H, usize>::new();
    let mut children = BTreeMap::<H, Vec<H>>::new();

    for &block in included {
        let parents = dag.parents_of(block).ok_or(OrderDagError::InvalidDag)?;

        let mut degree = 0usize;

        for &parent in parents {
            if included.contains(&parent) {
                degree += 1;
                children.entry(parent).or_default().push(block);
            }
        }

        indegree.insert(block, degree);
    }

    let compare = |left: &H, right: &H| decisions.compare_hash(left, right).then_with(|| left.cmp(right));

    let mut ready: Vec<H> = indegree.iter().filter_map(|(&block, &degree)| (degree == 0).then_some(block)).collect();

    ready.sort_by(compare);

    let mut order = Vec::with_capacity(included.len());

    while !ready.is_empty() {
        let block = ready.remove(0);
        order.push(block);

        if let Some(descendants) = children.get(&block) {
            for child in descendants {
                let degree = indegree.get_mut(child).ok_or(OrderDagError::InvalidDag)?;

                *degree -= 1;

                if *degree == 0 {
                    ready.push(*child);
                }
            }
        }

        ready.sort_by(compare);
    }

    if order.len() != included.len() {
        return Err(OrderDagError::InvalidDag);
    }

    Ok(order)
}

/// Verifies that the result contains each DAG block exactly once and
/// respects every parent-before-child dependency.
fn validate_final_order<H: Copy + Ord>(dag: &DagSnapshot<H>, order: &[H]) -> Result<(), OrderDagError> {
    let expected_count = dag.block_count();

    if order.len() != expected_count {
        return Err(OrderDagError::InvalidFinalOrdering);
    }

    // One map proves membership, uniqueness and provides parent positions.
    // A separate BTreeSet of actual blocks is unnecessary.
    let mut positions = BTreeMap::<H, usize>::new();

    for (index, &block) in order.iter().enumerate() {
        if !dag.contains(block) || positions.insert(block, index).is_some() {
            return Err(OrderDagError::InvalidFinalOrdering);
        }
    }

    if positions.len() != expected_count {
        return Err(OrderDagError::InvalidFinalOrdering);
    }

    for &block in order {
        let parents = dag.parents_of(block).ok_or(OrderDagError::InvalidFinalOrdering)?;
        let block_position = *positions.get(&block).ok_or(OrderDagError::InvalidFinalOrdering)?;

        for parent in parents {
            let parent_position = positions.get(parent).ok_or(OrderDagError::InvalidFinalOrdering)?;

            if *parent_position >= block_position {
                return Err(OrderDagError::InvalidFinalOrdering);
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct LowestHash;

    impl OrderDagDecisions<u64> for LowestHash {
        fn compare_hash(&self, left: &u64, right: &u64) -> Ordering {
            left.cmp(right)
        }
    }

    struct AnticonePriority;

    impl OrderDagDecisions<u64> for AnticonePriority {
        fn compare_hash(&self, left: &u64, right: &u64) -> Ordering {
            fn priority(block: &u64) -> u8 {
                match block {
                    1 => 0,
                    4 => 1,
                    5 => 2,
                    6 => 3,
                    2 => 4,
                    3 => 5,
                    0 => 6,
                    _ => 7,
                }
            }

            priority(left).cmp(&priority(right)).then_with(|| left.cmp(right))
        }
    }

    #[test]
    fn final_anticone_order_uses_induced_subdag_not_full_dag() {
        let dag =
            DagSnapshot::new([(0u64, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![1, 2]), (4, vec![2]), (5, vec![1]), (6, vec![1])])
                .unwrap();

        let anticone: BTreeSet<u64> = dag.anticone(3).into_iter().collect();

        assert_eq!(anticone, BTreeSet::from([4, 5, 6]));

        let all_blocks: BTreeSet<u64> = dag.blocks().collect();

        // Reproduce the old full-DAG-sort-then-filter behaviour.
        let full_order = hash_based_topological_order(&dag, &all_blocks, &AnticonePriority).unwrap();

        let old_filter_order: Vec<u64> = full_order.into_iter().filter(|block| anticone.contains(block)).collect();

        // New Algorithm 2 behaviour: order the induced anticone DAG.
        let induced_order = hash_based_topological_order(&dag, &anticone, &AnticonePriority).unwrap();

        // Block 4's parent 2 is outside anticone(3).
        // Its external dependency must not delay block 4.
        assert_eq!(old_filter_order, vec![5, 6, 4]);
        assert_eq!(induced_order, vec![4, 5, 6]);
    }

    // Generate rooted DAGs whose direct-parent sets are antichains.
    // This models the parent structure expected from a block DAG.
    fn enumerate_contextual_rank_dags(entries: &mut Vec<(u64, Vec<u64>)>, target_blocks: usize, checked: &mut usize) {
        if entries.len() == target_blocks {
            let dag = DagSnapshot::new(entries.clone()).expect("generated DAG must be valid");

            let full_result = order_dag(&dag, &LowestHash)
                .unwrap_or_else(|error| panic!("ORDER-DAG failed for generated DAG {:?}: {:?}", entries, error));

            // Independently reconstruct Definition 5 entries by
            // running ORDER-DAG(past(B)) for every non-genesis B.
            let mut expected = BTreeMap::<(u64, u64), usize>::new();

            for block in dag.blocks() {
                let parents = dag.parents_of(block).unwrap();

                if parents.is_empty() {
                    continue;
                }

                let past = strict_past_subdag(&dag, block).unwrap_or_else(|error| {
                    panic!(
                        "Could not construct strict past of block {} \
                             in DAG {:?}: {:?}",
                        block, entries, error
                    )
                });

                let past_result = order_dag(&past, &LowestHash)
                    .unwrap_or_else(|error| panic!("ORDER-DAG(past({})) failed in DAG {:?}: {:?}", block, entries, error));

                for round in past_result.conflict_rounds {
                    let key = (block, round.conflict_point);

                    if let Some(existing) = expected.insert(key, round.minimum_rank) {
                        assert_eq!(
                            existing, round.minimum_rank,
                            "Conflicting independently reconstructed \
                             contextual rank for {:?}, DAG {:?}",
                            key, entries
                        );
                    }
                }
            }

            assert_eq!(full_result.contextual_ranks, expected, "Contextual-rank propagation mismatch for DAG {:?}", entries);

            *checked += 1;
            return;
        }

        let current_dag = DagSnapshot::new(entries.clone()).expect("partial generated DAG must be valid");

        let next_block = entries.len() as u64;
        let subset_count = 1usize << entries.len();

        // Every non-empty subset of existing blocks is considered.
        // Keep only subsets whose members are pairwise incomparable.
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

            enumerate_contextual_rank_dags(entries, target_blocks, checked);

            entries.pop();
        }
    }

    #[test]
    fn contextual_ranks_propagate_over_exhaustive_small_dags() {
        let mut entries = vec![(0u64, vec![])];
        let mut checked = 0usize;

        enumerate_contextual_rank_dags(&mut entries, 6, &mut checked);

        assert!(checked > 0, "The exhaustive DAG generator did not produce any DAGs.");

        eprintln!("Verified contextual-rank propagation across {} generated DAGs.", checked);
    }

    #[test]
    fn orders_a_single_chain_recursively() {
        let dag = DagSnapshot::new([(0u64, vec![]), (1, vec![0]), (2, vec![1])]).unwrap();

        let result = order_dag(&dag, &LowestHash).unwrap();

        assert_eq!(result.selected_tip, 2);
        assert_eq!(result.order, vec![0, 1, 2]);

        assert_eq!(result.chain_parents, BTreeMap::from([(1, 0), (2, 1),]));

        assert!(result.conflict_rounds.is_empty());
    }

    #[test]
    fn resolves_a_two_branch_conflict() {
        let dag = DagSnapshot::new([(0u64, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![1]), (4, vec![2])]).unwrap();

        let result = order_dag(&dag, &LowestHash).unwrap();

        assert_eq!(result.selected_tip, 3);

        assert_eq!(result.chain_parents, BTreeMap::from([(1, 0), (2, 0), (3, 1), (4, 2),]));

        assert_eq!(result.order, vec![0, 1, 3, 2, 4]);

        assert_eq!(result.conflict_rounds.len(), 1);

        let round = &result.conflict_rounds[0];

        assert_eq!(round.conflict_point, 0);
        assert_eq!(round.partitions, vec![BTreeSet::from([3]), BTreeSet::from([4]),]);
        assert_eq!(round.ranks.len(), 2);
        assert_eq!(round.minimum_rank, *round.ranks.iter().min().unwrap(),);
        assert_eq!(round.selected_partition, BTreeSet::from([3]));
    }

    #[test]
    fn records_definition_five_rank_from_recursive_past_ordering() {
        let dag = DagSnapshot::new([(0u64, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![1]), (4, vec![2]), (5, vec![3, 4])]).unwrap();

        let result = order_dag(&dag, &LowestHash).unwrap();

        // ORDER-DAG(past(3)) finds conflict point g=0.
        assert_eq!(
            result.contextual_ranks.get(&(5, 0)),
            Some(&1),
            "Definition 5 rank for block 5 at conflict point 0 must be recorded",
        );
    }

    #[test]
    fn orders_dag_with_chain_bypassing_parent_in_future_context() {
        // Block 4 merges block 1 but selects chain-parent 3 (chain 3->2->0),
        // so 4 is in future(1) even though 1 is not on chain(4).
        // Block 8 merges {7, 4}; ORDER-DAG(past(8)) resolves the conflict at 0
        // (recording (8, 0), never (8, 1)). Outer ORDER-DAG then hits conflict
        // point 1 between tips {8, 10} where 4 is in future(1).
        let dag = DagSnapshot::new([
            (0u64, vec![]),
            (1, vec![0]),
            (2, vec![0]),
            (3, vec![2]),
            (4, vec![3, 1]),
            (5, vec![1]),
            (6, vec![5]),
            (7, vec![6]),
            (8, vec![7, 4]),
            (9, vec![1]),
            (10, vec![9]),
        ])
        .unwrap();

        let result = order_dag(&dag, &LowestHash)
            .expect("ORDER-DAG must resolve chain-bypassing parent in future(g) via LCA contextual rank");
        assert_eq!(result.chain_parents.get(&4), Some(&3));
        assert_eq!(result.chain_parents.get(&8), Some(&7));
        assert!(result.contextual_ranks.contains_key(&(8, 0)));
        assert!(!result.contextual_ranks.contains_key(&(8, 1)));
        assert_eq!(result.selected_tip, 8);
    }

    #[test]
    fn preserves_nested_definition_five_rank_while_resolving_outer_conflict() {
        // Inner conflict at genesis 0:
        //
        //          0
        //        /   \\
        //       1     2
        //       |     |
        //       3     4
        //        \\   /
        //          5
        //
        // Outer conflict at 5:
        //
        //          5
        //        /   \\
        //       6     7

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

        let result = order_dag(&dag, &LowestHash).unwrap_or_else(|error| panic!("Nested-conflict ORDER-DAG failed: {:?}", error));

        // Definition 5: block 5 has two disagreeing parents, 3 and 4.
        // Its rank at conflict point 0 must survive recursive propagation.
        assert_eq!(
            result.contextual_ranks.get(&(5, 0)),
            Some(&1),
            "Nested Definition 5 rank for block 5 at conflict point 0 was lost",
        );

        // Blocks 6 and 7 each have only one parent, so they do not
        // independently introduce a Definition 5 rank at conflict point 0.
        assert!(
            !result.contextual_ranks.contains_key(&(6, 0)),
            "Block 6 must not acquire a Definition 5 rank without disagreeing parents",
        );
        assert!(
            !result.contextual_ranks.contains_key(&(7, 0)),
            "Block 7 must not acquire a Definition 5 rank without disagreeing parents",
        );

        // Verify the recursively selected chain-parent structure.
        assert_eq!(result.chain_parents, BTreeMap::from([(1u64, 0u64), (2, 0), (3, 1), (4, 2), (5, 3), (6, 5), (7, 5),]),);

        // The current call must independently resolve the outer conflict at 5.
        assert_eq!(result.conflict_rounds.len(), 1);

        let outer_round = &result.conflict_rounds[0];

        assert_eq!(outer_round.conflict_point, 5);
        assert_eq!(outer_round.partitions, vec![BTreeSet::from([6u64]), BTreeSet::from([7u64]),],);

        assert!(
            outer_round.selected_partition.contains(&result.selected_tip),
            "Selected tip must belong to the winning outer partition",
        );

        // The final ordering must contain every block exactly once.
        assert_eq!(result.order.len(), 8);

        let ordered_blocks: BTreeSet<u64> = result.order.iter().copied().collect();

        assert_eq!(ordered_blocks, BTreeSet::from([0u64, 1, 2, 3, 4, 5, 6, 7]),);
    }

    #[test]
    fn rejects_a_dag_with_multiple_genesis_blocks() {
        let dag = DagSnapshot::new([(0u64, vec![]), (1, vec![]), (2, vec![0, 1])]).unwrap();

        assert_eq!(order_dag(&dag, &LowestHash), Err(OrderDagError::MissingGenesis),);
    }
}

#[cfg(test)]
mod unique_genesis_invariant_tests {
    use super::*;

    #[test]
    fn accepts_a_valid_single_root_dag() {
        let dag = DagSnapshot::new([(0u64, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![1, 2])]).unwrap();

        assert_eq!(unique_genesis(&dag), Ok(0));
    }

    #[test]
    fn rejects_multiple_root_components() {
        let dag = DagSnapshot::new([(0u64, vec![]), (1, vec![0]), (2, vec![]), (3, vec![2]), (4, vec![1, 3])]).unwrap();

        assert_eq!(unique_genesis(&dag), Err(OrderDagError::MissingGenesis),);
    }
}

#[cfg(test)]
mod persistent_order_dag_cache_tests {
    use super::*;
    use std::cmp::Ordering;

    struct LowestHash;

    impl OrderDagDecisions<u64> for LowestHash {
        fn compare_hash(&self, left: &u64, right: &u64) -> Ordering {
            left.cmp(right)
        }
    }

    fn chain(block_count: u64) -> DagSnapshot<u64> {
        DagSnapshot::new((0..block_count).map(|block| if block == 0 { (block, vec![]) } else { (block, vec![block - 1]) })).unwrap()
    }

    #[test]
    fn cached_results_match_full_recomputation_as_dag_grows() {
        let mut cache = OrderDagCache::new(16 * 1024 * 1024);

        for block_count in 1..=12 {
            let dag = chain(block_count);

            let expected = order_dag(&dag, &LowestHash).unwrap();
            let actual = order_dag_with_cache(&dag, &LowestHash, &mut cache).unwrap();

            assert_eq!(actual, expected, "Cache changed ORDER-DAG output at {block_count} blocks",);
        }

        let stats = cache.stats();

        assert!(stats.hits > 0, "Growing DAG history should reuse recursive past results");
        assert!(stats.entries > 0);
        assert!(stats.retained_bytes <= 16 * 1024 * 1024);
    }

    #[test]
    fn cached_results_match_on_branch_merge_growth() {
        let histories = [
            vec![(0u64, vec![]), (1, vec![0]), (2, vec![0])],
            vec![(0u64, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![1, 2])],
            vec![(0u64, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![1, 2]), (4, vec![1]), (5, vec![2])],
            vec![(0u64, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![1, 2]), (4, vec![1]), (5, vec![2]), (6, vec![3, 4, 5])],
        ];

        let mut cache = OrderDagCache::new(32 * 1024 * 1024);

        for history in histories {
            let dag = DagSnapshot::new(history).unwrap();

            let expected = order_dag(&dag, &LowestHash).unwrap();
            let actual = order_dag_with_cache(&dag, &LowestHash, &mut cache).unwrap();

            assert_eq!(actual, expected);
        }

        assert!(cache.stats().hits > 0, "Branch/merge history should reuse unchanged recursive past results",);
    }

    #[test]
    fn cache_keys_are_isolated_by_genesis() {
        let dag = chain(4);
        let result = Arc::new(order_dag(&dag, &LowestHash).unwrap());

        let cache = OrderDagCache::new(1024 * 1024);
        cache.insert(0, 3, result);

        assert!(cache.get(0, 3).is_some());
        assert!(cache.get(99, 3).is_none());
    }

    #[test]
    fn cache_memory_budget_evicts_old_entries() {
        let dag = chain(5);
        let result = Arc::new(order_dag(&dag, &LowestHash).unwrap());
        let one_entry = result.estimated_size_bytes() + size_of::<CachedOrderDagResult<u64>>();

        let cache = OrderDagCache::new(one_entry + 8);

        cache.insert(0, 10, Arc::clone(&result));
        cache.insert(0, 11, result);

        let stats = cache.stats();

        assert_eq!(stats.entries, 1);
        assert_eq!(stats.evictions, 1);
        assert!(stats.retained_bytes <= one_entry + 8);
    }

    #[test]
    fn zero_budget_disables_cache_without_changing_results() {
        let dag = chain(8);
        let mut cache = OrderDagCache::new(0);

        let expected = order_dag(&dag, &LowestHash).unwrap();
        let actual = order_dag_with_cache(&dag, &LowestHash, &mut cache).unwrap();

        assert_eq!(actual, expected);
        assert_eq!(cache.stats().entries, 0);
        assert_eq!(cache.stats().retained_bytes, 0);
    }
}
