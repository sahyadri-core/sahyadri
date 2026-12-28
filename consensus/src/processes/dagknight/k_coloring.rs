//! DAGKnight k-colouring (Algorithm 5).
//!
//! This implementation keeps agreement and rank calculation behind an
//! explicit rules interface. Those rules will be supplied by the later
//! DAGKnight ordering/rank implementation.
//!
//! Deterministic tie-breaking uses the smallest block identifier when
//! candidate colourings have equal size.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use super::DagSnapshot;
use super::agreement::{AgreementContext, AgreementError};

/// Protocol-specific agreement and rank queries.
///
/// `dag` is the current sub-DAG context, not necessarily the full DAG.
pub trait KColoringRules<H: Copy + Ord> {
    fn agrees(&self, dag: &DagSnapshot<H>, parent: H, current: H) -> Result<bool, KColoringError>;

    fn rank(&self, dag: &DagSnapshot<H>, block: H) -> Result<usize, KColoringError>;

    /// Contextual rank gate for a specific disagreeing `(parent, block)` edge.
    ///
    /// When `parent ∈ future(g)` has a chain that bypassed `g` (`g ∉ chain(parent)`),
    /// `ORDER-DAG(past(block))` resolved the conflict against `parent` at
    /// `g0 = LCA_chain(parent, block) < g` rather than at `g`.
    fn rank_for_disagreeing_parent(&self, dag: &DagSnapshot<H>, parent: H, block: H) -> Result<usize, KColoringError> {
        let _ = parent;
        self.rank(dag, block)
    }

    /// Canonical hash ordering.
    ///
    /// The default is Ord. Production block-hash types must ensure
    /// their Ord implementation matches protocol hash ordering.
    fn compare_hash(&self, left: &H, right: &H) -> Ordering {
        left.cmp(right)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KColoringResult<H: Copy + Ord> {
    /// The k-colouring of the strict past of the input block.
    pub blues: BTreeSet<H>,

    /// The k-chain in paper order: chain-parent first, genesis last.
    pub chain: Vec<H>,

    /// The selected chain predecessor of the input block.
    pub chain_parent: Option<H>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KColoringError {
    UnknownBlock,
    NoEligibleParent,
    InvalidPastSubgraph,
    InvalidContext,
    MissingContextualRank,
    InvalidVirtualCondition,
    Agreement(AgreementError),
}

/// Paper-defined Agreement and contextual Rank rules.
pub struct ContextualKColoringRules<'a, H: Copy + Ord> {
    full_dag: &'a DagSnapshot<H>,
    chain_parents: &'a BTreeMap<H, H>,
    contextual_ranks: &'a BTreeMap<(H, H), usize>,
}

impl<'a, H: Copy + Ord> ContextualKColoringRules<'a, H> {
    pub fn new(
        full_dag: &'a DagSnapshot<H>,
        chain_parents: &'a BTreeMap<H, H>,
        contextual_ranks: &'a BTreeMap<(H, H), usize>,
    ) -> Self {
        Self { full_dag, chain_parents, contextual_ranks }
    }
}

fn context_genesis<H: Copy + Ord>(dag: &DagSnapshot<H>) -> Result<H, KColoringError> {
    let roots: Vec<H> = dag.blocks().filter(|&block| dag.parents_of(block).map_or(false, |parents| parents.is_empty())).collect();

    if roots.len() != 1 {
        return Err(KColoringError::InvalidContext);
    }

    Ok(roots[0])
}

impl<'a, H: Copy + Ord> ContextualKColoringRules<'a, H> {
    /// Definition 4: calculate reps_G(X).
    pub fn representatives(&self, dag: &DagSnapshot<H>, candidates: &BTreeSet<H>) -> Result<Vec<H>, KColoringError> {
        let included: BTreeSet<H> = dag.blocks().collect();
        let genesis = context_genesis(dag)?;

        let context =
            AgreementContext::new(self.full_dag, &included, genesis, self.chain_parents).map_err(KColoringError::Agreement)?;

        let representatives = context.representatives(candidates).map_err(KColoringError::Agreement)?;

        Ok(representatives.into_iter().collect())
    }
}

impl<'a, H: Copy + Ord> ContextualKColoringRules<'a, H> {
    fn latest_common_chain_ancestor(&self, left: H, right: H) -> Result<Option<H>, KColoringError> {
        let mut left_chain = BTreeSet::new();
        let mut current = left;
        loop {
            if !left_chain.insert(current) {
                return Err(KColoringError::Agreement(AgreementError::InvalidChainParent));
            }
            let parents = self.full_dag.parents_of(current).ok_or(KColoringError::Agreement(AgreementError::UnknownBlock))?;
            match self.chain_parents.get(&current) {
                Some(&parent) => {
                    if !self.full_dag.contains(parent) || !parents.contains(&parent) {
                        return Err(KColoringError::Agreement(AgreementError::InvalidChainParent));
                    }
                    current = parent;
                }
                None if parents.is_empty() => break,
                None => return Err(KColoringError::Agreement(AgreementError::MissingChainParent)),
            }
        }

        let mut visited = BTreeSet::new();
        let mut current = right;
        loop {
            if left_chain.contains(&current) {
                return Ok(Some(current));
            }
            if !visited.insert(current) {
                return Err(KColoringError::Agreement(AgreementError::InvalidChainParent));
            }
            let parents = self.full_dag.parents_of(current).ok_or(KColoringError::Agreement(AgreementError::UnknownBlock))?;
            match self.chain_parents.get(&current) {
                Some(&parent) => {
                    if !self.full_dag.contains(parent) || !parents.contains(&parent) {
                        return Err(KColoringError::Agreement(AgreementError::InvalidChainParent));
                    }
                    current = parent;
                }
                None if parents.is_empty() => return Ok(None),
                None => return Err(KColoringError::Agreement(AgreementError::MissingChainParent)),
            }
        }
    }
}

impl<'a, H: Copy + Ord> KColoringRules<H> for ContextualKColoringRules<'a, H> {
    fn agrees(&self, dag: &DagSnapshot<H>, parent: H, current: H) -> Result<bool, KColoringError> {
        let genesis = context_genesis(dag)?;

        AgreementContext::agrees_pair_fast(self.full_dag, dag, genesis, self.chain_parents, parent, current)
            .map_err(KColoringError::Agreement)
    }

    fn rank(&self, dag: &DagSnapshot<H>, block: H) -> Result<usize, KColoringError> {
        let genesis = context_genesis(dag)?;

        self.contextual_ranks.get(&(block, genesis)).copied().ok_or(KColoringError::MissingContextualRank)
    }

    fn rank_for_disagreeing_parent(&self, dag: &DagSnapshot<H>, parent: H, block: H) -> Result<usize, KColoringError> {
        let genesis = context_genesis(dag)?;

        if let Some(&rank) = self.contextual_ranks.get(&(block, genesis)) {
            return Ok(rank);
        }

        if let Some(conflict_point) = self.latest_common_chain_ancestor(parent, block)? {
            if let Some(&rank) = self.contextual_ranks.get(&(block, conflict_point)) {
                return Ok(rank);
            }
        }

        Err(KColoringError::MissingContextualRank)
    }
}

struct Candidate<H: Copy + Ord> {
    parent: H,
    result: KColoringResult<H>,
}

/// Deterministic Kahn traversal using protocol hash order among
/// simultaneously-ready blocks.
fn hash_topological_order<H: Copy + Ord, R: KColoringRules<H>>(
    dag: &DagSnapshot<H>,
    included: &BTreeSet<H>,
    rules: &R,
) -> Result<Vec<H>, KColoringError> {
    // Algorithm 5 orders the selected parent's anticone itself.
    // Therefore, only edges whose endpoints are both in `included`
    // participate in this topological ordering.
    let mut indegree = BTreeMap::<H, usize>::new();
    let mut children = BTreeMap::<H, Vec<H>>::new();

    for &block in included {
        let parents = dag.parents_of(block).ok_or(KColoringError::InvalidPastSubgraph)?;

        let mut degree = 0usize;

        for &parent in parents {
            if included.contains(&parent) {
                degree += 1;
                children.entry(parent).or_default().push(block);
            }
        }

        indegree.insert(block, degree);
    }

    let compare = |left: &H, right: &H| rules.compare_hash(left, right).then_with(|| left.cmp(right));

    let mut ready: Vec<H> = indegree.iter().filter_map(|(&block, &degree)| (degree == 0).then_some(block)).collect();

    ready.sort_by(compare);

    let mut order = Vec::with_capacity(included.len());

    while !ready.is_empty() {
        let block = ready.remove(0);
        order.push(block);

        if let Some(descendants) = children.get(&block) {
            for child in descendants {
                let degree = indegree.get_mut(child).ok_or(KColoringError::InvalidPastSubgraph)?;

                *degree -= 1;

                if *degree == 0 {
                    ready.push(*child);
                }
            }
        }

        ready.sort_by(compare);
    }

    if order.len() != included.len() {
        return Err(KColoringError::InvalidPastSubgraph);
    }

    Ok(order)
}

/// Builds the induced sub-DAG containing `block` and its complete past.
fn past_subdag<H: Copy + Ord>(dag: &DagSnapshot<H>, block: H) -> Result<DagSnapshot<H>, KColoringError> {
    if !dag.contains(block) {
        return Err(KColoringError::UnknownBlock);
    }

    let past = std::sync::Arc::new(dag.past(block));
    if let Some(subdag) = dag.induced_parent_closed(std::sync::Arc::clone(&past)) {
        return Ok(subdag);
    }

    let entries = past
        .iter()
        .map(|&past_block| {
            let parents = dag.parents_of(past_block).ok_or(KColoringError::InvalidPastSubgraph)?;

            let included_parents = parents.iter().filter(|parent| past.contains(parent)).copied().collect::<Vec<_>>();

            Ok((past_block, included_parents))
        })
        .collect::<Result<Vec<_>, KColoringError>>()?;

    DagSnapshot::new(entries).map_err(|_| KColoringError::InvalidPastSubgraph)
}

/// Executes DAGKnight Algorithm 5 for `block`.
///
/// `k` is the colouring parameter. `free_search` controls whether
/// disagreeing parents may be recursively explored without the rank gate.
pub(super) type KColoringMemo<H> = BTreeMap<(H, bool), (KColoringResult<H>, Option<usize>)>;

#[inline]
fn record_next_k(slot: &mut Option<usize>, candidate: usize) {
    *slot = Some(match *slot {
        Some(prev) => prev.min(candidate),
        None => candidate,
    });
}

pub fn k_coloring<H: Copy + Ord, R: KColoringRules<H>>(
    dag: &DagSnapshot<H>,
    block: H,
    k: usize,
    free_search: bool,
    rules: &R,
) -> Result<KColoringResult<H>, KColoringError> {
    let mut memo = KColoringMemo::new();
    let mut next_k = None;
    k_coloring_inner(dag, block, k, free_search, rules, &mut memo, &mut next_k, false)
}

pub(super) fn k_coloring_with_memo<H: Copy + Ord, R: KColoringRules<H>>(
    dag: &DagSnapshot<H>,
    block: H,
    k: usize,
    free_search: bool,
    rules: &R,
    memo: &mut KColoringMemo<H>,
    next_k: &mut Option<usize>,
) -> Result<KColoringResult<H>, KColoringError> {
    k_coloring_inner(dag, block, k, free_search, rules, memo, next_k, false)
}

fn k_coloring_inner<H: Copy + Ord, R: KColoringRules<H>>(
    dag: &DagSnapshot<H>,
    block: H,
    k: usize,
    free_search: bool,
    rules: &R,
    memo: &mut KColoringMemo<H>,
    next_k: &mut Option<usize>,
    is_past_subdag: bool,
) -> Result<KColoringResult<H>, KColoringError> {
    if !dag.contains(block) {
        return Err(KColoringError::UnknownBlock);
    }

    let parents = dag.parents_of(block).ok_or(KColoringError::UnknownBlock)?;

    // The strict past is empty: this is the recursion base case.
    if parents.is_empty() {
        return Ok(KColoringResult { blues: BTreeSet::new(), chain: Vec::new(), chain_parent: None });
    }

    let mut candidates = Vec::<Candidate<H>>::new();
    let mut local_next_k: Option<usize> = None;

    for &parent in parents {
        let agrees = rules.agrees(dag, parent, block)?;

        let child_free_search = if agrees {
            Some(free_search)
        } else if free_search {
            Some(true)
        } else {
            let r = rules.rank_for_disagreeing_parent(dag, parent, block)?;
            if k > r {
                Some(true)
            } else {
                record_next_k(&mut local_next_k, r.saturating_add(1));
                None
            }
        };

        if let Some(next_free_search) = child_free_search {
            let result = if let Some((cached, cached_next_k)) = memo.get(&(parent, next_free_search)) {
                if let Some(nk) = *cached_next_k {
                    record_next_k(&mut local_next_k, nk);
                }
                KColoringResult {
                    blues: cached.blues.clone(),
                    chain: cached.chain.clone(),
                    chain_parent: cached.chain_parent,
                }
            } else {
                let parent_dag = past_subdag(dag, parent)?;
                let mut child_next_k = None;
                match k_coloring_inner(&parent_dag, parent, k, next_free_search, rules, memo, &mut child_next_k, true) {
                    Ok(res) => {
                        if let Some(nk) = child_next_k {
                            record_next_k(&mut local_next_k, nk);
                        }
                        res
                    }
                    Err(err) => {
                        if let Some(nk) = child_next_k {
                            record_next_k(&mut local_next_k, nk);
                        }
                        if let Some(nk) = local_next_k {
                            record_next_k(next_k, nk);
                        }
                        return Err(err);
                    }
                }
            };

            candidates.push(Candidate { parent, result });
        }
    }

    if let Some(nk) = local_next_k {
        record_next_k(next_k, nk);
    }

    if candidates.is_empty() {
        return Err(KColoringError::NoEligibleParent);
    }

    // Maximum recursive blue set wins.
    // Equal-sized candidates are resolved by the smallest block ID.
    candidates.sort_by(|a, b| b.result.blues.len().cmp(&a.result.blues.len()).then_with(|| rules.compare_hash(&a.parent, &b.parent)));

    let best = candidates.remove(0);
    let selected_parent = best.parent;

    let mut blues = best.result.blues;
    let mut chain = best.result.chain;

    blues.insert(selected_parent);
    chain.insert(0, selected_parent);

    // Algorithm 5, lines 14-16:
    // Traverse the selected parent's anticone in deterministic
    // topological order and apply both colouring conditions.
    let selected_parent_anticone: BTreeSet<H> = dag.anticone(selected_parent).into_iter().collect();

    let mut blue_selected_anticone_count = blues.intersection(&selected_parent_anticone).count();

    if blue_selected_anticone_count >= k {
        if selected_parent_anticone.iter().any(|candidate| !blues.contains(candidate)) {
            record_next_k(&mut local_next_k, blue_selected_anticone_count.saturating_add(1));
        }
    } else {
        let candidate_order = hash_topological_order(dag, &selected_parent_anticone, rules)?;

        for candidate in candidate_order {
            if blues.contains(&candidate) {
                continue;
            }

            if blue_selected_anticone_count >= k {
                record_next_k(&mut local_next_k, blue_selected_anticone_count.saturating_add(1));
                break;
            }

            let cand_past = dag.past(candidate);
            let cand_future = dag.future(candidate);
            let chain_anticone_count =
                chain.iter().filter(|block| !cand_past.contains(block) && !cand_future.contains(block)).count();

            if chain_anticone_count <= k {
                blues.insert(candidate);
                blue_selected_anticone_count += 1;
            } else {
                record_next_k(&mut local_next_k, chain_anticone_count);
            }
        }
    }

    if let Some(nk) = local_next_k {
        record_next_k(next_k, nk);
    }

    let result = KColoringResult { blues, chain, chain_parent: Some(selected_parent) };
    if is_past_subdag {
        memo.insert(
            (block, free_search),
            (
                KColoringResult {
                    blues: result.blues.clone(),
                    chain: result.chain.clone(),
                    chain_parent: result.chain_parent,
                },
                local_next_k,
            ),
        );
    }
    Ok(result)
}

/// K-Colouring of the conceptual virtual block virtual(G).
///
/// virtual(G) is not inserted into the DAG. Its parents are exactly
/// tips(G). This function evaluates those parents and then performs
/// the normal Algorithm 5 anticone extension.
///
/// Modes:
/// - free_search=true, conditioned_tips=None:
///   Algorithm 4 reference colouring F.
/// - free_search=false, conditioned_tips=Some(P_i):
///   Algorithm 4 conditioned chain for partition P_i.
///
/// In conditioned mode, only P_i's tips are considered to agree with
/// virtual(G). Other tips are excluded. The recursive colouring of
/// each selected tip still uses the real agreement/rank rules.
pub fn k_coloring_virtual<H: Copy + Ord, R: KColoringRules<H>>(
    dag: &DagSnapshot<H>,
    k: usize,
    free_search: bool,
    conditioned_tips: Option<&BTreeSet<H>>,
    rules: &R,
) -> Result<KColoringResult<H>, KColoringError> {
    match (free_search, conditioned_tips) {
        (true, None) | (false, Some(_)) => {}
        _ => return Err(KColoringError::InvalidVirtualCondition),
    }

    let tips: BTreeSet<H> = dag.tips().into_iter().collect();

    if tips.is_empty() {
        return Err(KColoringError::NoEligibleParent);
    }

    let eligible_tips = match conditioned_tips {
        Some(conditioned) => {
            if conditioned.is_empty() || conditioned.iter().any(|tip| !tips.contains(tip)) {
                return Err(KColoringError::InvalidVirtualCondition);
            }

            conditioned.clone()
        }
        None => tips,
    };

    let mut candidates = Vec::<Candidate<H>>::new();

    // Algorithm 5 parent recursion for virtual(G), sharing past-subdag memo across tips.
    let mut memo = KColoringMemo::new();
    let mut _next_k = None;
    for &tip in &eligible_tips {
        let result = k_coloring_with_memo(dag, tip, k, free_search, rules, &mut memo, &mut _next_k)?;

        candidates.push(Candidate { parent: tip, result });
    }

    if candidates.is_empty() {
        return Err(KColoringError::NoEligibleParent);
    }

    // Choose the parent with the largest recursive blue set.
    // Equal-sized candidates are resolved by canonical hash order.
    candidates.sort_by(|a, b| b.result.blues.len().cmp(&a.result.blues.len()).then_with(|| rules.compare_hash(&a.parent, &b.parent)));

    let best = candidates.remove(0);
    let selected_parent = best.parent;

    let mut blues = best.result.blues;
    let mut chain = best.result.chain;

    // virtual(G)'s selected chain-parent is the winning tip.
    blues.insert(selected_parent);
    chain.insert(0, selected_parent);

    // Algorithm 5 anticone extension.
    let selected_anticone: BTreeSet<H> = dag.anticone(selected_parent).into_iter().collect();

    let candidate_order = hash_topological_order(dag, &selected_anticone, rules)?;

    let mut blue_conflicts = blues.intersection(&selected_anticone).count();

    for candidate in candidate_order {
        let candidate_anticone: BTreeSet<H> = dag.anticone(candidate).into_iter().collect();

        let chain_conflicts = chain.iter().filter(|block| candidate_anticone.contains(block)).count();

        if chain_conflicts <= k && blue_conflicts < k && blues.insert(candidate) {
            blue_conflicts += 1;
        }
    }

    Ok(KColoringResult { blues, chain, chain_parent: Some(selected_parent) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtual_free_search_uses_all_dag_tips() {
        let dag = DagSnapshot::new([(0u64, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![1]), (4, vec![2])]).unwrap();

        let result = k_coloring_virtual(&dag, 1, true, None, &AllAgree).unwrap();

        assert_eq!(result.chain_parent, Some(3));
        assert_eq!(result.chain, vec![3, 1, 0]);
    }

    #[test]
    fn virtual_conditioned_coloring_uses_partition_tips() {
        let dag = DagSnapshot::new([(0u64, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![1]), (4, vec![2])]).unwrap();

        let partition = BTreeSet::from([4]);

        let result = k_coloring_virtual(&dag, 1, false, Some(&partition), &AllAgree).unwrap();

        assert_eq!(result.chain_parent, Some(4));
        assert_eq!(result.chain, vec![4, 2, 0]);
    }

    #[test]
    fn hash_topological_order_overrides_block_id_order() {
        let dag = DagSnapshot::new([(0u64, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![0]), (4, vec![1])]).unwrap();

        assert_eq!(dag.topological_order(), &[0, 1, 2, 3, 4]);

        let included: BTreeSet<u64> = dag.blocks().collect();

        assert_eq!(hash_topological_order(&dag, &included, &ReverseHash).unwrap(), vec![0, 3, 2, 1, 4],);
    }

    #[test]
    fn normal_coloring_uses_hash_topological_anticone_order() {
        let dag = DagSnapshot::new([(0u64, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![0]), (4, vec![1])]).unwrap();

        let result = k_coloring(&dag, 4, 1, false, &ReverseHash).unwrap();

        assert!(result.blues.contains(&3));
        assert!(!result.blues.contains(&2));
    }

    #[test]
    fn anticone_topological_order_ignores_external_ancestors() {
        // Block 3 has parents 1 and 2. Its chain parent is 1.
        // Blocks 4, 5 and 6 are all in anticone(3).
        //
        // Block 4 depends on block 2, which is outside anticone(3).
        // In the full DAG, blocks 5 and 6 can be processed before 4.
        // In the induced anticone DAG, the order is 4, 5, 6.
        let dag = DagSnapshot::new([
            (0u64, vec![]),
            (1, vec![0]),
            (2, vec![0]),
            (3, vec![1, 2]),
            (4, vec![2]),
            (5, vec![1]),
            (6, vec![1]),
            (7, vec![3]),
        ])
        .unwrap();

        let result = k_coloring(&dag, 7, 2, false, &PriorityHash).unwrap();

        assert_eq!(result.chain_parent, Some(3));
        assert_eq!(result.chain, vec![3, 1, 0]);

        // The induced anticone order admits 4 and 5, then rejects 6.
        assert_eq!(result.blues, BTreeSet::from([0, 1, 2, 3, 4, 5]));
    }

    #[test]
    fn virtual_coloring_uses_hash_topological_anticone_order() {
        let dag = DagSnapshot::new([(0u64, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![0]), (4, vec![1])]).unwrap();

        let result = k_coloring_virtual(&dag, 1, true, None, &ReverseHash).unwrap();

        assert_eq!(result.chain_parent, Some(4));
        assert!(result.blues.contains(&3));
        assert!(!result.blues.contains(&2));
    }

    #[test]
    fn virtual_coloring_rejects_non_tip_partition() {
        let dag = fork();
        let invalid_partition = BTreeSet::from([1]);

        assert_eq!(
            k_coloring_virtual(&dag, 1, false, Some(&invalid_partition), &AllAgree,),
            Err(KColoringError::InvalidVirtualCondition),
        );
    }

    #[test]
    fn virtual_coloring_rejects_ambiguous_mode() {
        let dag = fork();

        assert_eq!(
            k_coloring_virtual(&dag, 1, true, Some(&BTreeSet::from([3])), &AllAgree,),
            Err(KColoringError::InvalidVirtualCondition),
        );

        assert_eq!(k_coloring_virtual(&dag, 1, false, None, &AllAgree,), Err(KColoringError::InvalidVirtualCondition),);
    }

    struct AllAgree;

    impl KColoringRules<u64> for AllAgree {
        fn agrees(&self, _dag: &DagSnapshot<u64>, _parent: u64, _current: u64) -> Result<bool, KColoringError> {
            Ok(true)
        }

        fn rank(&self, _dag: &DagSnapshot<u64>, _block: u64) -> Result<usize, KColoringError> {
            Ok(0)
        }
    }

    struct PriorityHash;

    impl PriorityHash {
        fn priority(block: &u64) -> u8 {
            match block {
                1 => 0,
                4 => 1,
                5 => 2,
                6 => 3,
                2 => 4,
                3 => 5,
                7 => 6,
                0 => 7,
                _ => 8,
            }
        }
    }

    impl KColoringRules<u64> for PriorityHash {
        fn agrees(&self, _dag: &DagSnapshot<u64>, _parent: u64, _current: u64) -> Result<bool, KColoringError> {
            Ok(true)
        }

        fn rank(&self, _dag: &DagSnapshot<u64>, _block: u64) -> Result<usize, KColoringError> {
            Ok(0)
        }

        fn compare_hash(&self, left: &u64, right: &u64) -> Ordering {
            Self::priority(left).cmp(&Self::priority(right)).then_with(|| left.cmp(right))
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

    struct DisagreeAll {
        rank: usize,
    }

    impl KColoringRules<u64> for DisagreeAll {
        fn agrees(&self, _dag: &DagSnapshot<u64>, _parent: u64, _current: u64) -> Result<bool, KColoringError> {
            Ok(false)
        }

        fn rank(&self, _dag: &DagSnapshot<u64>, _block: u64) -> Result<usize, KColoringError> {
            Ok(self.rank)
        }
    }

    fn chain() -> DagSnapshot<u64> {
        DagSnapshot::new([(0, vec![]), (1, vec![0]), (2, vec![1])]).unwrap()
    }

    fn fork() -> DagSnapshot<u64> {
        DagSnapshot::new([(0, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![1, 2])]).unwrap()
    }

    #[test]
    fn contextual_rules_use_definition_three_and_five() {
        let dag = fork();

        let chain_parents = BTreeMap::from([(1, 0), (2, 0), (3, 1)]);

        let contextual_ranks = BTreeMap::from([((3, 0), 7)]);

        let rules = ContextualKColoringRules::new(&dag, &chain_parents, &contextual_ranks);

        assert_eq!(rules.agrees(&dag, 1, 3), Ok(true));
        assert_eq!(rules.agrees(&dag, 2, 3), Ok(false));
        assert_eq!(rules.rank(&dag, 3), Ok(7));
    }

    #[test]
    fn contextual_rules_reject_missing_definition_five_rank() {
        let dag = fork();

        let chain_parents = BTreeMap::from([(1, 0), (2, 0), (3, 1)]);

        let contextual_ranks = BTreeMap::new();

        let rules = ContextualKColoringRules::new(&dag, &chain_parents, &contextual_ranks);

        assert_eq!(rules.rank(&dag, 3), Err(KColoringError::MissingContextualRank),);
    }

    // Independent graph-operation oracle for Algorithm 5.
    // These helpers do not call production anticone(), past_subdag(),
    // or topological_order().

    fn ref_past(dag: &DagSnapshot<u64>, block: u64) -> BTreeSet<u64> {
        let mut visited = BTreeSet::new();
        let mut stack = vec![block];

        while let Some(current) = stack.pop() {
            if !visited.insert(current) {
                continue;
            }

            if let Some(parents) = dag.parents_of(current) {
                stack.extend(parents.iter().copied());
            }
        }

        visited
    }

    fn ref_is_ancestor(dag: &DagSnapshot<u64>, ancestor: u64, descendant: u64) -> bool {
        let mut visited = BTreeSet::new();
        let mut stack: Vec<u64> = dag.parents_of(descendant).unwrap().iter().copied().collect();

        while let Some(current) = stack.pop() {
            if current == ancestor {
                return true;
            }

            if visited.insert(current) {
                if let Some(parents) = dag.parents_of(current) {
                    stack.extend(parents.iter().copied());
                }
            }
        }

        false
    }

    fn ref_anticone(dag: &DagSnapshot<u64>, block: u64) -> BTreeSet<u64> {
        dag.blocks()
            .filter(|&candidate| {
                candidate != block && !ref_is_ancestor(dag, candidate, block) && !ref_is_ancestor(dag, block, candidate)
            })
            .collect()
    }

    fn ref_topological_order<R: KColoringRules<u64>>(dag: &DagSnapshot<u64>, included: &BTreeSet<u64>, rules: &R) -> Vec<u64> {
        let mut indegree = std::collections::BTreeMap::<u64, usize>::new();
        let mut children = std::collections::BTreeMap::<u64, Vec<u64>>::new();

        for &block in included {
            let parents = dag.parents_of(block).unwrap();

            let mut degree = 0usize;

            for &parent in parents {
                if included.contains(&parent) {
                    degree += 1;
                    children.entry(parent).or_default().push(block);
                }
            }

            indegree.insert(block, degree);
        }

        let compare = |left: &u64, right: &u64| rules.compare_hash(left, right).then_with(|| left.cmp(right));

        let mut ready: Vec<u64> = indegree.iter().filter_map(|(&block, &degree)| (degree == 0).then_some(block)).collect();

        ready.sort_by(compare);

        let mut order = Vec::with_capacity(included.len());

        while !ready.is_empty() {
            let block = ready.remove(0);
            order.push(block);

            if let Some(descendants) = children.get(&block) {
                for child in descendants {
                    let degree = indegree.get_mut(child).unwrap();
                    *degree -= 1;

                    if *degree == 0 {
                        ready.push(*child);
                    }
                }
            }

            ready.sort_by(compare);
        }

        assert_eq!(order.len(), included.len(), "reference induced sub-DAG must be acyclic");

        order
    }

    fn ref_past_subdag(dag: &DagSnapshot<u64>, block: u64) -> Result<DagSnapshot<u64>, KColoringError> {
        if !dag.contains(block) {
            return Err(KColoringError::UnknownBlock);
        }

        let past = ref_past(dag, block);

        let entries = past
            .iter()
            .map(|&current| {
                let parents = dag.parents_of(current).ok_or(KColoringError::InvalidPastSubgraph)?;

                let included = parents.iter().filter(|parent| past.contains(parent)).copied().collect::<Vec<_>>();

                Ok((current, included))
            })
            .collect::<Result<Vec<_>, KColoringError>>()?;

        DagSnapshot::new(entries).map_err(|_| KColoringError::InvalidPastSubgraph)
    }

    fn reference_k_coloring<R: KColoringRules<u64>>(
        dag: &DagSnapshot<u64>,
        block: u64,
        k: usize,
        free_search: bool,
        rules: &R,
    ) -> Result<KColoringResult<u64>, KColoringError> {
        if !dag.contains(block) {
            return Err(KColoringError::UnknownBlock);
        }

        let parents = dag.parents_of(block).ok_or(KColoringError::UnknownBlock)?;

        if parents.is_empty() {
            return Ok(KColoringResult { blues: BTreeSet::new(), chain: Vec::new(), chain_parent: None });
        }

        let mut candidates = Vec::new();

        for &parent in parents {
            let agrees = rules.agrees(dag, parent, block)?;

            if agrees || free_search || k > rules.rank_for_disagreeing_parent(dag, parent, block)? {
                let parent_dag = ref_past_subdag(dag, parent)?;

                let next_free_search = if agrees { free_search } else { true };

                let result = reference_k_coloring(&parent_dag, parent, k, next_free_search, rules)?;

                candidates.push((parent, result));
            }
        }

        if candidates.is_empty() {
            return Err(KColoringError::NoEligibleParent);
        }

        candidates.sort_by(|a, b| b.1.blues.len().cmp(&a.1.blues.len()).then_with(|| rules.compare_hash(&a.0, &b.0)));

        let (selected_parent, best) = candidates.remove(0);
        let mut blues = best.blues;
        let mut chain = best.chain;

        blues.insert(selected_parent);
        chain.insert(0, selected_parent);

        let selected_anticone = ref_anticone(dag, selected_parent);
        let candidate_order = ref_topological_order(dag, &selected_anticone, rules);

        for candidate in candidate_order {
            let candidate_anticone = ref_anticone(dag, candidate);

            let chain_conflicts = chain.iter().filter(|block| candidate_anticone.contains(block)).count();

            let blue_conflicts = blues.intersection(&selected_anticone).count();

            if chain_conflicts <= k && blue_conflicts < k {
                blues.insert(candidate);
            }
        }

        Ok(KColoringResult { blues, chain, chain_parent: Some(selected_parent) })
    }

    struct PatternRules {
        rank: usize,
    }

    impl KColoringRules<u64> for PatternRules {
        fn agrees(&self, _dag: &DagSnapshot<u64>, parent: u64, current: u64) -> Result<bool, KColoringError> {
            Ok((parent + current) % 2 == 0)
        }

        fn rank(&self, _dag: &DagSnapshot<u64>, _block: u64) -> Result<usize, KColoringError> {
            Ok(self.rank)
        }
    }

    fn merge_dag() -> DagSnapshot<u64> {
        DagSnapshot::new([
            (0, vec![]),
            (1, vec![0]),
            (2, vec![0]),
            (3, vec![0]),
            (4, vec![1, 2]),
            (5, vec![2, 3]),
            (6, vec![4, 5]),
            (7, vec![4, 5, 3]),
        ])
        .unwrap()
    }

    fn assert_matches_reference<R: KColoringRules<u64>>(dag: &DagSnapshot<u64>, rules: &R) {
        for block in dag.blocks() {
            for k in 0..=4 {
                for free_search in [false, true] {
                    let actual = k_coloring(dag, block, k, free_search, rules);

                    let expected = reference_k_coloring(dag, block, k, free_search, rules);

                    assert_eq!(
                        actual, expected,
                        "Mismatch: block={block}, k={k}, \
                         free_search={free_search}"
                    );
                }
            }
        }
    }

    // Generates rooted DAGs with pairwise-incomparable direct parents.
    // Uses independent ancestry queries to enforce the parent-antichain rule.
    fn enumerate_k_coloring_dags(entries: &mut Vec<(u64, Vec<u64>)>, target_blocks: usize, output: &mut Vec<Vec<(u64, Vec<u64>)>>) {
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

            enumerate_k_coloring_dags(entries, target_blocks, output);

            entries.pop();
        }
    }

    #[test]
    fn implementation_matches_reference_over_exhaustive_generated_dags() {
        let mut generated_dags = Vec::new();

        for target_blocks in 2..=6 {
            let mut entries = vec![(0u64, vec![])];

            enumerate_k_coloring_dags(&mut entries, target_blocks, &mut generated_dags);
        }

        let mut checked = 0usize;

        for entries in &generated_dags {
            let dag = DagSnapshot::new(entries.clone()).unwrap();

            // Agreement always succeeds.
            assert_matches_reference(&dag, &AllAgree);

            // Reverse canonical hash priority exercises a different
            // deterministic topological and parent tie-break order.
            assert_matches_reference(&dag, &ReverseHash);

            // Exercise rank-gated disagreeing-parent recursion.
            for rank in [0, 1, 2, 4] {
                assert_matches_reference(&dag, &DisagreeAll { rank });

                assert_matches_reference(&dag, &PatternRules { rank });
            }

            checked += 1;
        }

        assert_eq!(checked, generated_dags.len());
        assert!(checked > 0);

        eprintln!(
            "K-Colouring exhaustive comparison: {} generated DAGs, \
             rules=AllAgree/ReverseHash/DisagreeAll/PatternRules, \
             k=0..4, free_search=false/true.",
            checked
        );
    }

    #[test]
    fn k_zero_and_maximum_usize_are_deterministic() {
        let dag = fork();

        let zero = k_coloring(&dag, 3, 0, false, &AllAgree).unwrap();

        assert_eq!(zero.chain_parent, Some(1));
        assert_eq!(zero.chain, vec![1, 0]);
        assert_eq!(zero.blues, BTreeSet::from([0, 1]));

        let maximum_first = k_coloring(&dag, 3, usize::MAX, false, &AllAgree).unwrap();

        let maximum_second = k_coloring(&dag, 3, usize::MAX, false, &AllAgree).unwrap();

        assert_eq!(maximum_first, maximum_second);
        assert_eq!(maximum_first.chain_parent, Some(1));
        assert!(maximum_first.blues.contains(&0));
        assert!(maximum_first.blues.contains(&1));
    }

    #[test]
    fn implementation_matches_independent_reference() {
        let dags = [chain(), fork(), merge_dag()];

        for dag in &dags {
            assert_matches_reference(dag, &AllAgree);

            for rank in [0, 1, 2, 4] {
                assert_matches_reference(dag, &DisagreeAll { rank });

                assert_matches_reference(dag, &PatternRules { rank });
            }
        }
    }

    #[test]
    fn equal_sized_parent_candidates_use_smallest_parent() {
        let dag = fork();

        let result = k_coloring(&dag, 3, 1, true, &DisagreeAll { rank: 100 }).unwrap();

        assert_eq!(result.chain_parent, Some(1));
    }

    #[test]
    fn rank_gate_is_strictly_greater_than_rank() {
        let dag = fork();

        let at_boundary = k_coloring(&dag, 3, 1, false, &DisagreeAll { rank: 1 });

        let above_boundary = k_coloring(&dag, 3, 2, false, &DisagreeAll { rank: 1 });

        assert_eq!(at_boundary, Err(KColoringError::NoEligibleParent),);

        assert!(above_boundary.is_ok());
    }

    #[test]
    fn colours_chain_past() {
        let dag = chain();

        let result = k_coloring(&dag, 2, 0, false, &AllAgree).unwrap();

        assert_eq!(result.blues, BTreeSet::from([0, 1]));
        assert_eq!(result.chain, vec![1, 0]);
        assert_eq!(result.chain_parent, Some(1));
    }

    #[test]
    fn free_search_explores_disagreeing_parents() {
        let dag = fork();

        let result = k_coloring(&dag, 3, 1, true, &DisagreeAll { rank: 100 }).unwrap();

        assert_eq!(result.chain_parent, Some(1));
        assert_eq!(result.blues, BTreeSet::from([0, 1, 2]));
        assert_eq!(result.chain, vec![1, 0]);
    }

    #[test]
    fn rank_gate_allows_search_when_k_is_greater() {
        let dag = fork();

        let result = k_coloring(&dag, 3, 1, false, &DisagreeAll { rank: 0 }).unwrap();

        assert_eq!(result.chain_parent, Some(1));
    }

    #[test]
    fn rank_gate_rejects_disagreeing_parents() {
        let dag = fork();

        let result = k_coloring(&dag, 3, 1, false, &DisagreeAll { rank: 1 });

        assert_eq!(result, Err(KColoringError::NoEligibleParent));
    }

    #[test]
    fn unknown_block_is_rejected() {
        let dag = chain();

        assert_eq!(k_coloring(&dag, 99, 0, false, &AllAgree), Err(KColoringError::UnknownBlock));
    }
}
