//! State-valid projection of an Ashwa DAG.
//!
//! The original DAG remains authoritative for topology and DAGKnight ordering.
//! This module derives a second graph containing only state-valid ancestors,
//! reconnecting around invalid blocks to their nearest state-valid ancestors.
//!
//! The module is intentionally pure: callers supply the state-validity
//! predicate. It never reads local storage or mutates consensus status.

use std::collections::{BTreeSet, HashSet};

use crate::processes::dagknight::DagSnapshot;

/// Errors encountered while constructing the state-valid projection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateProjectionError {
    CandidateNotInDag,
    MissingGenesis,
    MissingParentMetadata,
    InvalidProjectedDag,
    NoStateValidAncestor,
    CheckpointNotInDag,
    CheckpointNotAncestor,
    CheckpointDisconnected,
}

/// A DAG projection for state execution, separate from the full consensus DAG.
///
/// `dag` contains all state-valid ancestors of `candidate`, plus the candidate
/// itself. Edges bypass state-invalid blocks and point to the nearest
/// state-valid ancestor frontier. The candidate is treated as not-yet-validated.
pub struct StateValidDagProjection<H: Copy + Ord> {
    dag: DagSnapshot<H>,
    candidate: H,
    candidate_parents: Vec<H>,
}

impl<H: Copy + Ord> StateValidDagProjection<H> {
    /// The projected DAG to pass to Ashwa's canonical ORDER-DAG orchestrator.
    pub fn dag(&self) -> &DagSnapshot<H> {
        &self.dag
    }

    /// The candidate's immediate parents in the state-valid projection.
    pub fn candidate_parents(&self) -> &[H] {
        &self.candidate_parents
    }

    /// The candidate represented by this projection.
    pub fn candidate(&self) -> H {
        self.candidate
    }

    /// Consume the wrapper and return the projected DAG.
    pub fn into_dag(self) -> DagSnapshot<H> {
        self.dag
    }
}

/// Build a state-valid projection of `dag` ending at `candidate`.
///
/// For every original parent edge, traversal stops at the first
/// state-valid ancestor on that path. Invalid nodes are omitted from the
/// projected graph; valid nodes remain and are reconnected to their nearest
/// valid ancestor frontier. The unique DAG root is always retained.
///
/// `is_state_valid` must report the already-established state validity of
/// real blocks. The candidate itself is not queried: it is always included
/// as the unvalidated tip whose state is about to be calculated.
pub fn build_state_valid_projection<H, F>(
    dag: &DagSnapshot<H>,
    candidate: H,
    mut is_state_valid: F,
) -> Result<StateValidDagProjection<H>, StateProjectionError>
where
    H: Copy + Ord + std::hash::Hash,
    F: FnMut(H) -> bool,
{
    if !dag.contains(candidate) {
        return Err(StateProjectionError::CandidateNotInDag);
    }

    let genesis = dag.genesis().ok_or(StateProjectionError::MissingGenesis)?;
    let candidate_past = dag.past(candidate);
    if !candidate_past.contains(&candidate) {
        return Err(StateProjectionError::CandidateNotInDag);
    }

    // Cache the supplied predicate exactly once per real ancestor. The root
    // is intrinsically valid for projection purposes, including synthetic
    // Ashwa ORIGIN, which has no ordinary block-status record.
    let mut validity = HashSet::<H>::with_capacity(candidate_past.len());
    for block in candidate_past.iter().copied() {
        if block == candidate {
            continue;
        }
        if block == genesis || is_state_valid(block) {
            validity.insert(block);
        }
    }

    let mut projected_entries = Vec::<(H, Vec<H>)>::new();

    // Keep every state-valid real ancestor. Its projected parents are the
    // nearest state-valid ancestors reachable through its original parents.
    for block in candidate_past.iter().copied() {
        if block == candidate || !validity.contains(&block) {
            continue;
        }

        // The unique genesis is the root of the projection as well. It has
        // no parents to traverse; treating its empty parent set as an error
        // would reject every otherwise-valid projection.
        if block == genesis {
            projected_entries.push((block, Vec::new()));
            continue;
        }

        let original_parents = dag.parents_of(block).ok_or(StateProjectionError::MissingParentMetadata)?;
        let projected_parents = nearest_state_valid_ancestors(dag, original_parents.iter().copied(), genesis, &validity)?;

        projected_entries.push((block, projected_parents));
    }

    // Preserve all valid parents of the candidate, including parallel
    // branches, while bypassing invalid tips and their invalid ancestry.
    let original_candidate_parents = dag.parents_of(candidate).ok_or(StateProjectionError::MissingParentMetadata)?;
    if original_candidate_parents.is_empty() {
        return Err(StateProjectionError::NoStateValidAncestor);
    }
    let candidate_parents = nearest_state_valid_ancestors(dag, original_candidate_parents.iter().copied(), genesis, &validity)?;

    projected_entries.push((candidate, candidate_parents.clone()));

    let projected_dag = DagSnapshot::new(projected_entries).map_err(|_| StateProjectionError::InvalidProjectedDag)?;

    // Defensive invariants: the candidate must be a tip and every projected
    // parent must exist in the projected graph.
    let projected_tips = projected_dag.tips();
    if projected_tips.as_slice() != [candidate] {
        return Err(StateProjectionError::InvalidProjectedDag);
    }
    if candidate_parents.iter().any(|parent| !projected_dag.contains(*parent)) {
        return Err(StateProjectionError::InvalidProjectedDag);
    }

    Ok(StateValidDagProjection { dag: projected_dag, candidate, candidate_parents })
}

/// Find the maximal state-valid ancestor frontier above `genesis`.
///
/// Traversal stops at a valid block, so its valid ancestors are not duplicated
/// through that path. A final antichain reduction protects callers whose
/// original parent list is not already an antichain.
fn nearest_state_valid_ancestors<H, I>(
    dag: &DagSnapshot<H>,
    starting_parents: I,
    genesis: H,
    validity: &HashSet<H>,
) -> Result<Vec<H>, StateProjectionError>
where
    H: Copy + Ord + std::hash::Hash,
    I: IntoIterator<Item = H>,
{
    let mut pending: Vec<H> = starting_parents.into_iter().collect();
    let mut visited = HashSet::<H>::with_capacity(pending.len());
    let mut frontier = HashSet::<H>::new();

    while let Some(current) = pending.pop() {
        if !visited.insert(current) {
            continue;
        }

        if current == genesis || validity.contains(&current) {
            frontier.insert(current);
            continue;
        }

        let parents = dag.parents_of(current).ok_or(StateProjectionError::MissingParentMetadata)?;
        if parents.is_empty() {
            // A unique-root DAG should only reach the root, which is handled
            // above. An unknown second root is an invalid projection.
            return Err(StateProjectionError::NoStateValidAncestor);
        }
        pending.extend(parents.iter().copied());
    }

    if frontier.is_empty() {
        return Err(StateProjectionError::NoStateValidAncestor);
    }

    // Keep only maximal elements: if A is an ancestor of B and both were
    // reached by separate original-parent paths, B subsumes A as a direct
    // projected parent while A remains in B's own projected history.
    let mut frontier_items: Vec<H> = frontier.iter().copied().collect();
    frontier_items.sort_unstable();

    // Mark frontier members that are ancestors of another frontier member.
    // Each descendant's past is retrieved once, not once per pair.
    let mut subsumed = HashSet::<H>::with_capacity(frontier_items.len());

    for descendant in frontier_items.iter().copied() {
        let descendant_past = dag.past(descendant);

        if descendant_past.len() <= frontier_items.len() {
            // Small past: scan it once and use constant-time frontier membership.
            for ancestor in descendant_past.iter().copied() {
                if ancestor != descendant && frontier.contains(&ancestor) {
                    subsumed.insert(ancestor);
                }
            }
        } else {
            // Large past: scan the smaller frontier and query the past.
            for ancestor in frontier_items.iter().copied() {
                if ancestor != descendant && descendant_past.contains(&ancestor) {
                    subsumed.insert(ancestor);
                }
            }
        }
    }

    let maximal: Vec<H> = frontier_items.into_iter().filter(|ancestor| !subsumed.contains(ancestor)).collect();

    if maximal.is_empty() {
        return Err(StateProjectionError::NoStateValidAncestor);
    }

    // The sorted frontier was filtered without changing its order.
    Ok(maximal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn dag(entries: impl IntoIterator<Item = (u64, Vec<u64>)>) -> DagSnapshot<u64> {
        DagSnapshot::new(entries).expect("test DAG must be valid")
    }

    #[test]
    fn bypasses_a_multi_block_disqualified_branch_but_keeps_its_valid_frontier() {
        //   0 -- 1 (valid) -----------\
        //    \                       4 (candidate)
        //     2 (invalid) -- 3 (invalid)/
        let full = dag([(0, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![2]), (4, vec![1, 3])]);
        let valid = BTreeSet::from([0u64, 1]);

        let projection = build_state_valid_projection(&full, 4, |block| valid.contains(&block)).unwrap();

        assert_eq!(projection.candidate_parents(), &[1]);
        assert_eq!(projection.dag().blocks().collect::<BTreeSet<_>>(), BTreeSet::from([0, 1, 4]));
        assert_eq!(projection.dag().parents_of(4).unwrap().iter().copied().collect::<Vec<_>>(), vec![1]);
        assert_eq!(projection.dag().tips(), vec![4]);
    }

    #[test]
    fn preserves_two_valid_parallel_branches_for_order_dag() {
        //       0
        //      / \
        //     1   2 (both valid)
        //      \ /
        //       3 (invalid)
        //        \
        //         4 (candidate), with a second direct parent 2
        let full = dag([(0, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![1]), (4, vec![2, 3])]);
        let valid = BTreeSet::from([0u64, 1, 2]);

        let projection = build_state_valid_projection(&full, 4, |block| valid.contains(&block)).unwrap();

        assert_eq!(projection.candidate_parents(), &[1, 2]);
        assert_eq!(projection.dag().parents_of(4).unwrap().iter().copied().collect::<Vec<_>>(), vec![1, 2]);
        assert_eq!(projection.dag().blocks().collect::<BTreeSet<_>>(), BTreeSet::from([0, 1, 2, 4]));
    }

    #[test]
    fn reconnects_a_state_valid_descendant_after_an_invalid_intermediate() {
        // 0 -> 1(valid) -> 3(invalid) -> 5(valid) -> 6(candidate)
        //  \-> 2(valid) --------------------/
        let full = dag([(0, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![1]), (5, vec![3]), (6, vec![2, 5])]);
        let valid = BTreeSet::from([0u64, 1, 2, 5]);

        let projection = build_state_valid_projection(&full, 6, |block| valid.contains(&block)).unwrap();

        assert_eq!(projection.dag().parents_of(5).unwrap().iter().copied().collect::<Vec<_>>(), vec![1]);
        assert_eq!(projection.candidate_parents(), &[2, 5]);
        assert_eq!(projection.dag().blocks().collect::<BTreeSet<_>>(), BTreeSet::from([0, 1, 2, 5, 6]));
    }

    #[test]
    fn projected_state_dag_is_accepted_by_canonical_order_dag() {
        use sahyadri_hashes::Hash;

        fn h(value: u64) -> Hash {
            Hash::from(value)
        }

        // Full graph has an invalid side branch: 0 -> 2 -> 3.
        // The candidate 4 references both valid block 1 and invalid block 3.
        let full =
            DagSnapshot::new([(h(0), vec![]), (h(1), vec![h(0)]), (h(2), vec![h(0)]), (h(3), vec![h(2)]), (h(4), vec![h(1), h(3)])])
                .expect("test DAG must be valid");
        let valid = BTreeSet::from([h(0), h(1)]);

        let projection = build_state_valid_projection(&full, h(4), |block| valid.contains(&block)).unwrap();
        assert_eq!(projection.candidate(), h(4));
        assert_eq!(projection.candidate_parents(), &[h(1)]);

        let projected_dag = projection.into_dag();
        let ordering = crate::processes::ashwa::AshwaOrchestrator::canonical()
            .order(
                &crate::processes::ashwa::DagContext::new(projected_dag.blocks().map(|block| {
                    let parents = projected_dag
                        .parents_of(block)
                        .expect("projected block must have parent metadata")
                        .iter()
                        .copied()
                        .collect::<Vec<_>>();
                    (block, parents)
                }))
                .expect("state-valid projection must form a valid Ashwa DAG context"),
            )
            .expect("canonical ORDER-DAG must accept the state-valid projection");
        let result =
            ordering.block_consensus_result(&projected_dag, h(4)).expect("candidate must have a canonical projection chain parent");

        assert_eq!(ordering.selected_tip, h(4));
        assert_eq!(result.chain_parent, Some(h(1)));
        assert!(result.ordered_mergeset.is_empty());
    }

    #[test]
    fn retains_the_unique_root_when_no_other_ancestor_is_state_valid() {
        // The unique root is intrinsically valid for projection purposes,
        // even when the caller reports every ordinary block as invalid.
        let full = dag([(0u64, vec![]), (1, vec![0])]);
        let projection = build_state_valid_projection(&full, 1, |_| false).unwrap();
        assert_eq!(projection.candidate_parents(), &[0]);
    }
}

// ASHWA_STATE_PROJECTION_RESOLVER_V1
//
// Deterministically validates the complete ancestor DAG in topological order.
// A block becomes eligible for later state projections only after the caller
// confirms that its projected state transition is valid.

/// Result of resolving all ancestors of a candidate against state-valid
/// projections.
///
/// The candidate itself is not state-validated by this resolver. Its
/// projection is returned for the caller to calculate and verify.
pub struct StateProjectionResolution<H: Copy + Ord> {
    /// Real ancestors accepted by the caller, in deterministic topological order.
    pub valid_ancestors: Vec<H>,

    /// Real ancestors rejected by the caller, in deterministic topological order.
    pub invalid_ancestors: Vec<H>,

    /// Final state-valid projection for the not-yet-validated candidate.
    pub candidate_projection: StateValidDagProjection<H>,
}

/// Errors produced while resolving ancestor projections.
#[derive(Debug)]
pub enum StateProjectionResolutionError<E> {
    Projection(StateProjectionError),
    Validation(E),
}

/// Resolve state validity from the unique root towards `candidate`.
///
/// For every real ancestor:
/// 1. Construct its projection using only previously accepted ancestors.
/// 2. Pass that projection to `validate_ancestor`.
/// 3. Add the block to the eligible set only if validation returns `Ok(true)`.
///
/// `validate_ancestor` must verify the block's state commitment using the
/// projected ORDER-DAG state parent and projected state mergeset. It must
/// not use local status alone as proof of validity.
///
/// The candidate is deliberately not passed to the callback. Its completed
/// projection is returned for template construction or candidate validation.
pub fn resolve_state_valid_projection<H, F, E>(
    dag: &DagSnapshot<H>,
    candidate: H,
    validate_ancestor: F,
) -> Result<StateProjectionResolution<H>, StateProjectionResolutionError<E>>
where
    H: Copy + Ord + std::hash::Hash,
    F: FnMut(H, &StateValidDagProjection<H>) -> Result<bool, E>,
{
    resolve_state_valid_projection_with_fast_status(dag, candidate, |_| Ok(None), validate_ancestor)
}

/// Same as `resolve_state_valid_projection`, but allows callers to supply an
/// O(1) persisted-status lookup (`Ok(Some(true))` for already-committed
/// `StatusStateValid`, `Ok(Some(false))` for `StatusDisqualifiedFromChain`,
/// `Ok(None)` to run full projection + validation).
pub fn resolve_state_valid_projection_with_fast_status<H, S, F, E>(
    dag: &DagSnapshot<H>,
    candidate: H,
    mut fast_status: S,
    mut validate_ancestor: F,
) -> Result<StateProjectionResolution<H>, StateProjectionResolutionError<E>>
where
    H: Copy + Ord + std::hash::Hash,
    S: FnMut(H) -> Result<Option<bool>, E>,
    F: FnMut(H, &StateValidDagProjection<H>) -> Result<bool, E>,
{
    use std::collections::BTreeSet;

    if !dag.contains(candidate) {
        return Err(StateProjectionResolutionError::Projection(StateProjectionError::CandidateNotInDag));
    }

    let genesis = dag.genesis().ok_or_else(|| StateProjectionResolutionError::Projection(StateProjectionError::MissingGenesis))?;

    if candidate == genesis {
        return Err(StateProjectionResolutionError::Projection(StateProjectionError::NoStateValidAncestor));
    }

    let topological = state_projection_topological_past(dag, candidate).map_err(StateProjectionResolutionError::Projection)?;

    // The unique root is intrinsically eligible. It does not require an
    // ordinary block status or a persisted state-context record.
    let mut state_valid = BTreeSet::from([genesis]);
    let mut valid_ancestors = Vec::new();
    let mut invalid_ancestors = Vec::new();

    for block in topological {
        if block == genesis || block == candidate {
            continue;
        }

        let accepted = match fast_status(block).map_err(StateProjectionResolutionError::Validation)? {
            Some(known) => known,
            None => {
                let projection = build_state_valid_projection(dag, block, |ancestor| state_valid.contains(&ancestor))
                    .map_err(StateProjectionResolutionError::Projection)?;
                validate_ancestor(block, &projection).map_err(StateProjectionResolutionError::Validation)?
            }
        };

        if accepted {
            state_valid.insert(block);
            valid_ancestors.push(block);
        } else {
            invalid_ancestors.push(block);
        }
    }

    let candidate_projection = build_state_valid_projection(dag, candidate, |ancestor| state_valid.contains(&ancestor))
        .map_err(StateProjectionResolutionError::Projection)?;

    Ok(StateProjectionResolution { valid_ancestors, invalid_ancestors, candidate_projection })
}

/// Deterministic Kahn ordering of the inclusive past of `candidate`.
///
/// Ready blocks are selected by their ordered hash value. Every parent is
/// emitted before its child. This function does not use legacy ordering ordering.
fn state_projection_topological_past<H: Copy + Ord>(dag: &DagSnapshot<H>, candidate: H) -> Result<Vec<H>, StateProjectionError> {
    use std::collections::{BTreeMap, BTreeSet};

    if !dag.contains(candidate) {
        return Err(StateProjectionError::CandidateNotInDag);
    }

    let included = dag.past(candidate);

    if !included.contains(&candidate) {
        return Err(StateProjectionError::CandidateNotInDag);
    }

    let mut indegree = BTreeMap::<H, usize>::new();
    let mut children = BTreeMap::<H, BTreeSet<H>>::new();

    for block in included.iter().copied() {
        let parents = dag.parents_of(block).ok_or(StateProjectionError::MissingParentMetadata)?;

        let mut count = 0usize;

        for parent in parents.iter().copied() {
            if included.contains(&parent) {
                count = count.checked_add(1).ok_or(StateProjectionError::InvalidProjectedDag)?;

                children.entry(parent).or_default().insert(block);
            }
        }

        indegree.insert(block, count);
    }

    let mut ready = indegree.iter().filter_map(|(&block, &degree)| (degree == 0).then_some(block)).collect::<BTreeSet<_>>();

    let mut ordered = Vec::with_capacity(included.len());

    while let Some(block) = ready.iter().next().copied() {
        ready.remove(&block);
        ordered.push(block);

        if let Some(block_children) = children.get(&block) {
            for child in block_children.iter().copied() {
                let degree = indegree.get_mut(&child).ok_or(StateProjectionError::InvalidProjectedDag)?;

                *degree = degree.checked_sub(1).ok_or(StateProjectionError::InvalidProjectedDag)?;

                if *degree == 0 {
                    ready.insert(child);
                }
            }
        }
    }

    if ordered.len() != included.len() {
        return Err(StateProjectionError::InvalidProjectedDag);
    }

    Ok(ordered)
}

#[cfg(test)]
mod state_projection_resolution_tests {
    use super::*;
    use std::collections::BTreeSet;

    fn dag(entries: impl IntoIterator<Item = (u64, Vec<u64>)>) -> DagSnapshot<u64> {
        DagSnapshot::new(entries).expect("test DAG must be valid")
    }

    #[test]
    fn resolves_invalid_branches_before_accepting_valid_descendant() {
        // 0
        // |\
        // 1 2 (invalid)
        // |  |
        // |  3 (invalid)
        // | /
        // 4 (valid after bypass)
        // |
        // 5 (candidate)
        let full = dag([(0, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![2]), (4, vec![1, 3]), (5, vec![4])]);

        let expected_valid = BTreeSet::from([1u64, 4u64]);
        let mut validation_order = Vec::new();

        let resolution = resolve_state_valid_projection(&full, 5, |block, projection| {
            validation_order.push(block);

            match block {
                1 | 2 => {
                    assert_eq!(projection.candidate_parents(), &[0]);
                }
                3 => {
                    // Invalid block 2 is bypassed to the root.
                    assert_eq!(projection.candidate_parents(), &[0]);
                }
                4 => {
                    // Invalid branch 2 -> 3 is bypassed.
                    assert_eq!(projection.candidate_parents(), &[1]);
                }
                other => panic!("unexpected ancestor callback for {other}"),
            }

            Ok::<bool, &'static str>(expected_valid.contains(&block))
        })
        .expect("projection resolution should succeed");

        assert_eq!(validation_order, vec![1, 2, 3, 4]);
        assert_eq!(resolution.valid_ancestors, vec![1, 4]);
        assert_eq!(resolution.invalid_ancestors, vec![2, 3]);

        // The candidate continues from the valid descendant, not the
        // disqualified branch tips.
        assert_eq!(resolution.candidate_projection.candidate_parents(), &[4]);
        assert_eq!(resolution.candidate_projection.dag().blocks().collect::<BTreeSet<_>>(), BTreeSet::from([0, 1, 4, 5]));
    }

    #[test]
    fn preserves_independent_valid_parallel_branches() {
        //       0
        //      / \
        //     1   2
        //      \ /
        //       3 (candidate)
        let full = dag([(0, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![1, 2])]);

        let resolution = resolve_state_valid_projection(&full, 3, |_block, _projection| Ok::<bool, &'static str>(true))
            .expect("both parallel branches should validate");

        assert_eq!(resolution.valid_ancestors, vec![1, 2]);
        assert!(resolution.invalid_ancestors.is_empty());
        assert_eq!(resolution.candidate_projection.candidate_parents(), &[1, 2]);
    }

    #[test]
    fn validation_error_is_propagated_without_marking_block_valid() {
        let full = dag([(0u64, vec![]), (1, vec![0]), (2, vec![1])]);

        let result = resolve_state_valid_projection(&full, 2, |_block, _projection| Err::<bool, _>("state database unavailable"));

        assert!(matches!(result, Err(StateProjectionResolutionError::Validation("state database unavailable"))));
    }
}

// ASHWA_STATE_CONTEXT_DERIVATION_V1

/// Derive the state-execution parent and canonical mergeset by running
/// Ashwa's actual DAGKnight ORDER-DAG over a completed state-valid projection.
///
/// This does not modify the full-DAG Ashwa metadata. The returned record is
/// intended to be persisted only after the corresponding block passes
/// state-transition verification.
pub fn derive_ashwa_state_context(
    projection: &StateValidDagProjection<sahyadri_hashes::Hash>,
) -> Result<crate::model::ashwa_state_context::AshwaStateContextData, String> {
    use super::dag_context::DagContext;
    use super::orchestrator::AshwaOrchestrator;

    let candidate = projection.candidate();

    let context =
        DagContext::from_snapshot(projection.dag().clone()).map_err(|error| format!("Ashwa state projection context: {error:?}"))?;

    let orchestrator = AshwaOrchestrator::canonical();

    let ordering = orchestrator.order(&context).map_err(|error| format!("Ashwa state projection ORDER-DAG: {error:?}"))?;

    let consensus = ordering
        .block_consensus_result(context.dag(), candidate)
        .map_err(|error| format!("Ashwa state projection mergeset: {error:?}"))?;

    let state_parent = consensus.chain_parent.ok_or_else(|| "non-root state projection candidate has no state parent".to_string())?;

    Ok(crate::model::ashwa_state_context::AshwaStateContextData::from_projection(state_parent, consensus.ordered_mergeset))
}

#[cfg(test)]
mod state_context_derivation_tests {
    use super::*;
    use sahyadri_hashes::Hash;

    fn h(value: u64) -> Hash {
        Hash::from(value)
    }

    #[test]
    fn derives_state_parent_after_bypassing_disqualified_branch() {
        //      0
        //     / \
        //    1   2 (invalid)
        //         |
        //         3 (invalid)
        //        /
        //       4 (candidate)
        let full =
            DagSnapshot::new([(h(0), vec![]), (h(1), vec![h(0)]), (h(2), vec![h(0)]), (h(3), vec![h(2)]), (h(4), vec![h(1), h(3)])])
                .unwrap();

        let projection = build_state_valid_projection(&full, h(4), |block| block == h(1)).unwrap();

        let state_context = derive_ashwa_state_context(&projection).unwrap();

        assert_eq!(state_context.state_parent, Some(h(1)));
        assert!(state_context.state_mergeset.is_empty());
    }

    #[test]
    fn derives_canonical_mergeset_for_parallel_valid_branches() {
        //       0
        //      / \
        //     1   2
        //      \ /
        //       3 (candidate)
        let full = DagSnapshot::new([(h(0), vec![]), (h(1), vec![h(0)]), (h(2), vec![h(0)]), (h(3), vec![h(1), h(2)])]).unwrap();

        let projection = build_state_valid_projection(&full, h(3), |_| true).unwrap();

        let state_context = derive_ashwa_state_context(&projection).unwrap();

        let parent = state_context.state_parent.unwrap();

        assert!(parent == h(1) || parent == h(2), "state parent must be a valid direct parent in the projected DAG");

        let other = if parent == h(1) { h(2) } else { h(1) };

        assert_eq!(state_context.state_mergeset, vec![other]);
    }
}

// ASHWA_CHECKPOINT_STATE_PROJECTION_V1
//
// Build a state-execution DAG rooted at a locally trusted checkpoint.
//
// This deliberately does not modify the original full DAG. Blocks before
// the checkpoint are outside this execution context; blocks in the
// checkpoint's future that are also in candidate's past are retained.
//
// The caller MUST establish checkpoint trust independently (for example,
// by authenticating the checkpoint header and SyncWave account root).

/// Construct the original-topology sub-DAG between `checkpoint` and
/// `candidate`, with `checkpoint` as its unique root.
///
/// The returned graph contains:
/// - the checkpoint;
/// - descendants of the checkpoint that are in candidate's inclusive past;
/// - original parent edges whose endpoints are both in that sub-DAG.
///
/// Parent edges crossing from pre-checkpoint history are intentionally
/// omitted. No synthetic block hash or fake genesis is introduced.
pub fn build_checkpoint_anchored_dag<H>(
    dag: &DagSnapshot<H>,
    candidate: H,
    checkpoint: H,
) -> Result<DagSnapshot<H>, StateProjectionError>
where
    H: Copy + Ord,
{
    if !dag.contains(candidate) {
        return Err(StateProjectionError::CandidateNotInDag);
    }

    if !dag.contains(checkpoint) {
        return Err(StateProjectionError::CheckpointNotInDag);
    }

    if candidate != checkpoint && !dag.is_ancestor(checkpoint, candidate) {
        return Err(StateProjectionError::CheckpointNotAncestor);
    }

    let candidate_past = dag.past(candidate);
    let checkpoint_future = dag.future(checkpoint);

    let included: BTreeSet<H> = candidate_past.intersection(&checkpoint_future).copied().collect();

    if !included.contains(&checkpoint) || !included.contains(&candidate) {
        return Err(StateProjectionError::CheckpointNotAncestor);
    }

    let mut entries = Vec::with_capacity(included.len());

    for block in included.iter().copied() {
        if block == checkpoint {
            // The checkpoint is the explicit state boundary.
            // Its original parents belong to the already-committed history.
            entries.push((block, Vec::new()));
            continue;
        }

        let original_parents = dag.parents_of(block).ok_or(StateProjectionError::MissingParentMetadata)?;

        let retained_parents = original_parents.intersection(&included).copied().collect::<Vec<_>>();

        // Every retained descendant must have at least one path edge
        // connecting it to the checkpoint inside this restricted DAG.
        if retained_parents.is_empty() {
            return Err(StateProjectionError::CheckpointDisconnected);
        }

        entries.push((block, retained_parents));
    }

    let anchored = DagSnapshot::new(entries).map_err(|_| StateProjectionError::InvalidProjectedDag)?;

    if anchored.genesis() != Some(checkpoint) {
        return Err(StateProjectionError::InvalidProjectedDag);
    }

    Ok(anchored)
}

/// Build a state-valid projection whose trusted root is `checkpoint`.
///
/// Only blocks in the checkpoint-rooted DAG can enter the resulting
/// execution projection.
pub fn build_checkpoint_state_valid_projection<H, F>(
    dag: &DagSnapshot<H>,
    candidate: H,
    checkpoint: H,
    is_state_valid: F,
) -> Result<StateValidDagProjection<H>, StateProjectionError>
where
    H: Copy + Ord + std::hash::Hash,
    F: FnMut(H) -> bool,
{
    if candidate == checkpoint {
        return Err(StateProjectionError::NoStateValidAncestor);
    }

    let anchored = build_checkpoint_anchored_dag(dag, candidate, checkpoint)?;

    build_state_valid_projection(&anchored, candidate, is_state_valid)
}

/// Resolve state validity after a trusted checkpoint.
///
/// The checkpoint is intrinsically eligible as the externally authenticated
/// state boundary. Every descendant between it and candidate is validated
/// in deterministic topological order. Pre-checkpoint ancestors are never
/// passed to `validate_ancestor`.
pub fn resolve_checkpoint_state_valid_projection<H, F, E>(
    dag: &DagSnapshot<H>,
    candidate: H,
    checkpoint: H,
    validate_ancestor: F,
) -> Result<StateProjectionResolution<H>, StateProjectionResolutionError<E>>
where
    H: Copy + Ord + std::hash::Hash,
    F: FnMut(H, &StateValidDagProjection<H>) -> Result<bool, E>,
{
    let anchored = build_checkpoint_anchored_dag(dag, candidate, checkpoint).map_err(StateProjectionResolutionError::Projection)?;

    resolve_state_valid_projection(&anchored, candidate, validate_ancestor)
}

#[cfg(test)]
mod checkpoint_projection_tests {
    use super::*;

    fn checkpoint_dag() -> DagSnapshot<u64> {
        // Pre-checkpoint history:
        //
        //       0
        //      / \
        //     1   2
        //      \ /
        //       3  <-- trusted checkpoint
        //
        // Post-checkpoint history:
        //
        //       3
        //      / \
        //     4   5
        //      \ /
        //       6  <-- candidate
        DagSnapshot::new([(0u64, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![1, 2]), (4, vec![3]), (5, vec![3]), (6, vec![4, 5])])
            .expect("fixture DAG must be valid")
    }

    #[test]
    fn checkpoint_context_excludes_pre_checkpoint_history() {
        let dag = checkpoint_dag();

        let anchored = build_checkpoint_anchored_dag(&dag, 6, 3).unwrap();

        assert_eq!(anchored.genesis(), Some(3));
        assert_eq!(anchored.blocks().collect::<Vec<_>>(), vec![3, 4, 5, 6],);

        assert_eq!(anchored.parents_of(3).unwrap().len(), 0);
        assert_eq!(anchored.parents_of(6).unwrap().iter().copied().collect::<Vec<_>>(), vec![4, 5],);
    }

    #[test]
    fn checkpoint_resolver_only_validates_post_checkpoint_ancestors() {
        let dag = checkpoint_dag();
        let mut visited = Vec::new();

        let resolution = resolve_checkpoint_state_valid_projection(&dag, 6, 3, |block, _projection| {
            visited.push(block);
            Ok::<bool, ()>(true)
        })
        .unwrap();

        assert_eq!(visited, vec![4, 5]);
        assert_eq!(resolution.valid_ancestors, vec![4, 5]);
        assert!(resolution.invalid_ancestors.is_empty());

        assert_eq!(resolution.candidate_projection.dag().genesis(), Some(3),);

        assert_eq!(resolution.candidate_projection.dag().blocks().collect::<Vec<_>>(), vec![3, 4, 5, 6],);
    }

    #[test]
    fn checkpoint_resolver_bypasses_a_post_checkpoint_invalid_branch() {
        let dag = checkpoint_dag();

        let resolution =
            resolve_checkpoint_state_valid_projection(&dag, 6, 3, |block, _projection| Ok::<bool, ()>(block != 5)).unwrap();

        assert_eq!(resolution.valid_ancestors, vec![4]);
        assert_eq!(resolution.invalid_ancestors, vec![5]);

        assert_eq!(resolution.candidate_projection.dag().blocks().collect::<Vec<_>>(), vec![3, 4, 6],);

        // Block 4 dominates checkpoint 3 in the valid-parent frontier.
        assert_eq!(resolution.candidate_projection.candidate_parents(), &[4],);
    }

    #[test]
    fn rejects_checkpoint_that_is_not_candidate_ancestor() {
        let dag = DagSnapshot::new([(0u64, vec![]), (1, vec![0]), (2, vec![0])]).unwrap();

        assert!(matches!(build_checkpoint_anchored_dag(&dag, 2, 1), Err(StateProjectionError::CheckpointNotAncestor)));
    }

    #[test]
    fn rejects_checkpoint_missing_from_local_dag() {
        let dag = DagSnapshot::new([(0u64, vec![]), (1, vec![0])]).unwrap();

        assert!(matches!(build_checkpoint_anchored_dag(&dag, 1, 99), Err(StateProjectionError::CheckpointNotInDag)));
    }
}
