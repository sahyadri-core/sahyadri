//! DAGKnight Definitions 3 and 4:
//! Context-relative chain agreement and representatives.

use std::collections::{BTreeMap, BTreeSet};

use super::DagSnapshot;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgreementError {
    InvalidDagContext,
    UnknownBlock,
    MissingChainParent,
    InvalidChainParent,
    CandidateNotTip,
    CandidateSetDoesNotAgree,
}

/// Agreement context over a subset of a full DAG.
///
/// `dag` must contain the full graph, including ancestors outside
/// the context. `included` identifies the blocks belonging to G,
/// and `genesis` is genesis(G).
///
/// Keeping the full DAG is essential: a block in future(g) may have
/// a selected chain-parent outside future(g).
pub struct AgreementContext<'a, H: Copy + Ord> {
    dag: &'a DagSnapshot<H>,
    included: BTreeSet<H>,
    genesis: H,
    chain_parents: &'a BTreeMap<H, H>,
}

impl<'a, H: Copy + Ord> AgreementContext<'a, H> {
    pub fn new(
        dag: &'a DagSnapshot<H>,
        included: &BTreeSet<H>,
        genesis: H,
        chain_parents: &'a BTreeMap<H, H>,
    ) -> Result<Self, AgreementError> {
        if included.is_empty()
            || !included.contains(&genesis)
            || !dag.contains(genesis)
            || included.iter().any(|block| !dag.contains(*block))
        {
            return Err(AgreementError::InvalidDagContext);
        }

        // The context must have exactly one root, and it must be
        // the explicitly supplied context genesis.
        let roots: Vec<H> = included
            .iter()
            .filter(|&&block| dag.parents_of(block).map_or(false, |parents| !parents.iter().any(|parent| included.contains(parent))))
            .copied()
            .collect();

        if roots != vec![genesis] {
            return Err(AgreementError::InvalidDagContext);
        }

        // Every included block must descend from the context genesis
        // in the DAG topology. Since `roots == vec![genesis]` above and
        // `dag` is acyclic, a single forward BFS inside `included` is
        // equivalent and avoids O(V) separate `dag.past()` traversals.
        let mut reachable = BTreeSet::from([genesis]);
        let mut stack = vec![genesis];
        while let Some(current) = stack.pop() {
            if let Some(children) = dag.children_of(current) {
                for child in children.iter().copied() {
                    if included.contains(&child) && reachable.insert(child) {
                        stack.push(child);
                    }
                }
            }
        }
        if reachable.len() != included.len() {
            return Err(AgreementError::InvalidDagContext);
        }

        Ok(Self { dag, included: included.clone(), genesis, chain_parents })
    }

    /// Fast pairwise agreement check for an already-identified context genesis,
    /// avoiding O(V) AgreementContext allocation and BFS on every parent edge.
    pub fn agrees_pair_fast(
        full_dag: &DagSnapshot<H>,
        context_dag: &DagSnapshot<H>,
        genesis: H,
        chain_parents: &BTreeMap<H, H>,
        left: H,
        right: H,
    ) -> Result<bool, AgreementError> {
        if !full_dag.contains(genesis) || !context_dag.contains(genesis) {
            return Err(AgreementError::InvalidDagContext);
        }
        if !context_dag.contains(left) || !context_dag.contains(right) {
            return Err(AgreementError::UnknownBlock);
        }

        let first_successor = |block: H| -> Result<Option<H>, AgreementError> {
            if block == genesis {
                return Ok(None);
            }
            let mut current = block;
            let mut visited = BTreeSet::new();
            loop {
                if !visited.insert(current) {
                    return Err(AgreementError::InvalidChainParent);
                }
                let parents = full_dag.parents_of(current).ok_or(AgreementError::UnknownBlock)?;
                let parent = match chain_parents.get(&current) {
                    Some(parent) => *parent,
                    None if parents.is_empty() => return Ok(None),
                    None => return Err(AgreementError::MissingChainParent),
                };
                if !full_dag.contains(parent) || !parents.contains(&parent) {
                    return Err(AgreementError::InvalidChainParent);
                }
                if parent == genesis {
                    return Ok(Some(current));
                }
                current = parent;
            }
        };

        let mut common_successor = None;
        let mut has_non_genesis = false;
        for block in [left, right] {
            if block == genesis {
                continue;
            }
            has_non_genesis = true;
            let Some(successor) = first_successor(block)? else {
                return Ok(false);
            };
            match common_successor {
                None => common_successor = Some(successor),
                Some(existing) if existing == successor => {}
                Some(_) => return Ok(false),
            }
        }
        Ok(common_successor.is_some() || !has_non_genesis)
    }

    pub fn genesis(&self) -> H {
        self.genesis
    }

    pub fn included(&self) -> &BTreeSet<H> {
        &self.included
    }

    /// Returns the first chain block after context genesis on
    /// `block`'s chain-parent path.
    ///
    /// None means the chain-parent path does not pass through
    /// this context's genesis. This is a valid disagreement,
    /// not a malformed DAG.
    pub fn first_chain_successor_after(&self, block: H) -> Result<Option<H>, AgreementError> {
        if !self.included.contains(&block) {
            return Err(AgreementError::UnknownBlock);
        }

        if block == self.genesis {
            return Ok(None);
        }

        let mut current = block;
        let mut visited = BTreeSet::new();

        loop {
            if !visited.insert(current) {
                return Err(AgreementError::InvalidChainParent);
            }

            let parents = self.dag.parents_of(current).ok_or(AgreementError::UnknownBlock)?;

            let parent = match self.chain_parents.get(&current) {
                Some(parent) => *parent,
                None if parents.is_empty() => {
                    // We reached the full DAG's genesis without
                    // encountering the context genesis.
                    return Ok(None);
                }
                None => return Err(AgreementError::MissingChainParent),
            };

            // Validate the chain-parent against the full DAG,
            // not merely the restricted context.
            if !self.dag.contains(parent) || !parents.contains(&parent) {
                return Err(AgreementError::InvalidChainParent);
            }

            if parent == self.genesis {
                return Ok(Some(current));
            }

            current = parent;
        }
    }

    /// Definition 3:
    ///
    /// X agrees in G iff every block in X shares a chain ancestor
    /// strictly after genesis(G).
    ///
    /// Equivalently, every block must have the same first chain
    /// successor after the context genesis.
    pub fn agrees(&self, blocks: &BTreeSet<H>) -> Result<bool, AgreementError> {
        if blocks.is_empty() {
            return Ok(false);
        }

        let mut common_successor = None;
        let mut has_non_genesis = false;

        for &block in blocks {
            // The context genesis is its own common ancestor.
            // It does not select a successor branch by itself.
            if block == self.genesis {
                continue;
            }

            has_non_genesis = true;

            let successor = match self.first_chain_successor_after(block)? {
                Some(successor) => successor,
                None => return Ok(false),
            };

            match common_successor {
                None => common_successor = Some(successor),
                Some(existing) if existing == successor => {}
                Some(_) => return Ok(false),
            }
        }

        // A set containing only the context genesis agrees
        // on the genesis itself.
        Ok(common_successor.is_some() || !has_non_genesis)
    }

    /// Returns the tips of this context DAG, not the tips of the
    /// full underlying DAG.
    pub fn tips(&self) -> BTreeSet<H> {
        let mut blocks_with_context_children = BTreeSet::new();

        for &block in &self.included {
            if let Some(parents) = self.dag.parents_of(block) {
                for &parent in parents {
                    if self.included.contains(&parent) {
                        blocks_with_context_children.insert(parent);
                    }
                }
            }
        }

        self.included.difference(&blocks_with_context_children).copied().collect()
    }

    fn past_union(&self, blocks: &BTreeSet<H>) -> Result<BTreeSet<H>, AgreementError> {
        let mut result = BTreeSet::new();

        for &block in blocks {
            if !self.included.contains(&block) {
                return Err(AgreementError::UnknownBlock);
            }

            result.extend(self.dag.past(block).intersection(&self.included).copied());
        }

        Ok(result)
    }

    /// Definition 4:
    ///
    /// reps_G(X) =
    /// { x in past_G(X) \\ past_G(tips(G) \\ X) :
    ///   X union {x} agrees in G }
    pub fn representatives(&self, candidates: &BTreeSet<H>) -> Result<BTreeSet<H>, AgreementError> {
        if candidates.is_empty() {
            return Err(AgreementError::CandidateSetDoesNotAgree);
        }

        let tips = self.tips();

        if candidates.iter().any(|block| !tips.contains(block)) {
            return Err(AgreementError::CandidateNotTip);
        }

        if !self.agrees(candidates)? {
            return Err(AgreementError::CandidateSetDoesNotAgree);
        }

        let candidate_past = self.past_union(candidates)?;

        let competing_tips: BTreeSet<H> = tips.difference(candidates).copied().collect();

        let competing_past = self.past_union(&competing_tips)?;

        let exclusive_past: BTreeSet<H> = candidate_past.difference(&competing_past).copied().collect();

        let mut result = BTreeSet::new();

        for block in exclusive_past {
            let mut combined = candidates.clone();
            combined.insert(block);

            if self.agrees(&combined)? {
                result.insert(block);
            }
        }

        Ok(result)
    }
}

/// Convenience function for Definition 3.
pub fn agrees_in_context<H: Copy + Ord>(
    dag: &DagSnapshot<H>,
    included: &BTreeSet<H>,
    genesis: H,
    blocks: &BTreeSet<H>,
    chain_parents: &BTreeMap<H, H>,
) -> Result<bool, AgreementError> {
    AgreementContext::new(dag, included, genesis, chain_parents)?.agrees(blocks)
}

/// Convenience function for Definition 4.
pub fn representatives<H: Copy + Ord>(
    dag: &DagSnapshot<H>,
    included: &BTreeSet<H>,
    genesis: H,
    candidates: &BTreeSet<H>,
    chain_parents: &BTreeMap<H, H>,
) -> Result<BTreeSet<H>, AgreementError> {
    AgreementContext::new(dag, included, genesis, chain_parents)?.representatives(candidates)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Independent Definition 3/4 oracle.
    //
    // These helpers deliberately avoid AgreementContext's
    // first_chain_successor_after(), agrees(), tips(), and
    // past_union() implementations.

    fn reference_chain_path(dag: &DagSnapshot<u64>, chain_parents: &BTreeMap<u64, u64>, block: u64) -> Option<Vec<u64>> {
        let mut path = vec![block];
        let mut current = block;
        let mut visited = BTreeSet::from([block]);

        loop {
            let parents = dag.parents_of(current)?;

            if parents.is_empty() {
                return Some(path);
            }

            let parent = *chain_parents.get(&current)?;

            if !parents.contains(&parent) || !visited.insert(parent) {
                return None;
            }

            path.push(parent);
            current = parent;
        }
    }

    fn reference_agrees(
        dag: &DagSnapshot<u64>,
        included: &BTreeSet<u64>,
        genesis: u64,
        blocks: &BTreeSet<u64>,
        chain_parents: &BTreeMap<u64, u64>,
    ) -> bool {
        if blocks.is_empty() || blocks.iter().any(|block| !included.contains(block)) {
            return false;
        }

        let mut common_successor: Option<u64> = None;
        let mut has_non_genesis = false;

        for &block in blocks {
            // Preserve the existing context-genesis boundary convention:
            // genesis itself does not choose a successor branch.
            if block == genesis {
                continue;
            }

            has_non_genesis = true;

            let Some(path) = reference_chain_path(dag, chain_parents, block) else {
                return false;
            };

            // The path is newest-to-oldest. The first entry after
            // context genesis is the chain successor of that genesis.
            let Some(genesis_position) = path.iter().position(|item| *item == genesis) else {
                return false;
            };

            if genesis_position == 0 {
                return false;
            }

            let successor = path[genesis_position - 1];

            match common_successor {
                None => common_successor = Some(successor),
                Some(existing) if existing == successor => {}
                Some(_) => return false,
            }
        }

        common_successor.is_some() || !has_non_genesis
    }

    fn reference_context_tips(dag: &DagSnapshot<u64>, included: &BTreeSet<u64>) -> BTreeSet<u64> {
        let mut blocks_with_context_children = BTreeSet::new();

        for &child in included {
            let parents = dag.parents_of(child).unwrap();

            for &parent in parents {
                if included.contains(&parent) {
                    blocks_with_context_children.insert(parent);
                }
            }
        }

        included.difference(&blocks_with_context_children).copied().collect()
    }

    fn reference_past_union(dag: &DagSnapshot<u64>, included: &BTreeSet<u64>, blocks: &BTreeSet<u64>) -> BTreeSet<u64> {
        let mut result = BTreeSet::new();

        for &block in blocks {
            let mut stack = vec![block];

            while let Some(current) = stack.pop() {
                if !included.contains(&current) || !result.insert(current) {
                    continue;
                }

                if let Some(parents) = dag.parents_of(current) {
                    stack.extend(parents.iter().copied());
                }
            }
        }

        result
    }

    fn reference_representatives(
        dag: &DagSnapshot<u64>,
        included: &BTreeSet<u64>,
        genesis: u64,
        candidates: &BTreeSet<u64>,
        chain_parents: &BTreeMap<u64, u64>,
    ) -> Option<BTreeSet<u64>> {
        let tips = reference_context_tips(dag, included);

        if candidates.is_empty()
            || candidates.iter().any(|block| !tips.contains(block))
            || !reference_agrees(dag, included, genesis, candidates, chain_parents)
        {
            return None;
        }

        let candidate_past = reference_past_union(dag, included, candidates);

        let competing_tips: BTreeSet<u64> = tips.difference(candidates).copied().collect();

        let competing_past = reference_past_union(dag, included, &competing_tips);

        let exclusive_past: BTreeSet<u64> = candidate_past.difference(&competing_past).copied().collect();

        let mut representatives = BTreeSet::new();

        for block in exclusive_past {
            let mut combined = candidates.clone();
            combined.insert(block);

            if reference_agrees(dag, included, genesis, &combined, chain_parents) {
                representatives.insert(block);
            }
        }

        Some(representatives)
    }

    fn enumerate_small_antichain_dags(
        entries: &mut Vec<(u64, Vec<u64>)>,
        target_blocks: usize,
        output: &mut Vec<Vec<(u64, Vec<u64>)>>,
    ) {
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

            enumerate_small_antichain_dags(entries, target_blocks, output);

            entries.pop();
        }
    }

    fn enumerate_chain_parent_assignments<F>(
        dag: &DagSnapshot<u64>,
        non_genesis_blocks: &[u64],
        index: usize,
        chain_parents: &mut BTreeMap<u64, u64>,
        callback: &mut F,
    ) where
        F: FnMut(&BTreeMap<u64, u64>),
    {
        if index == non_genesis_blocks.len() {
            callback(chain_parents);
            return;
        }

        let block = non_genesis_blocks[index];
        let parents = dag.parents_of(block).unwrap();

        for &parent in parents {
            chain_parents.insert(block, parent);

            enumerate_chain_parent_assignments(dag, non_genesis_blocks, index + 1, chain_parents, callback);
        }

        chain_parents.remove(&block);
    }

    fn all_blocks(dag: &DagSnapshot<u64>) -> BTreeSet<u64> {
        dag.blocks().collect()
    }

    fn branch_dag() -> DagSnapshot<u64> {
        DagSnapshot::new([(0, vec![]), (1, vec![0]), (2, vec![1]), (3, vec![0]), (4, vec![2]), (5, vec![3]), (6, vec![4])]).unwrap()
    }

    fn branch_chain_parents() -> BTreeMap<u64, u64> {
        BTreeMap::from([(1, 0), (2, 1), (3, 0), (4, 2), (5, 3), (6, 4)])
    }

    #[test]
    fn definitions_three_and_four_match_independent_oracle_exhaustively() {
        let mut generated_dags = Vec::new();

        // Enumerate rooted DAGs up to six blocks, with antichain
        // direct-parent sets.
        for target_blocks in 2..=6 {
            let mut entries = vec![(0u64, vec![])];

            enumerate_small_antichain_dags(&mut entries, target_blocks, &mut generated_dags);
        }

        let mut assignment_count = 0usize;
        let mut context_count = 0usize;
        let mut agreement_queries = 0usize;
        let mut representative_queries = 0usize;

        for entries in &generated_dags {
            let dag = DagSnapshot::new(entries.clone()).unwrap();
            let genesis = dag.genesis().unwrap();

            let non_genesis_blocks: Vec<u64> = dag.blocks().filter(|block| *block != genesis).collect();

            enumerate_chain_parent_assignments(&dag, &non_genesis_blocks, 0, &mut BTreeMap::new(), &mut |chain_parents| {
                assignment_count += 1;

                // Every block can define an inclusive-future context.
                for context_genesis in dag.blocks() {
                    let included = dag.future(context_genesis);

                    let context = AgreementContext::new(&dag, &included, context_genesis, chain_parents).unwrap_or_else(|error| {
                        panic!(
                            "Invalid future context: genesis={} DAG={:?} \
                                 chain_parents={:?} error={:?}",
                            context_genesis, entries, chain_parents, error
                        )
                    });

                    context_count += 1;

                    // Exhaustively test Definition 3 for every
                    // non-empty subset of this context.
                    let context_blocks: Vec<u64> = included.iter().copied().collect();

                    for mask in 1usize..(1usize << context_blocks.len()) {
                        let blocks: BTreeSet<u64> = context_blocks
                            .iter()
                            .enumerate()
                            .filter_map(|(index, block)| ((mask & (1usize << index)) != 0).then_some(*block))
                            .collect();

                        let expected = reference_agrees(&dag, &included, context_genesis, &blocks, chain_parents);

                        let actual = context.agrees(&blocks).unwrap_or_else(|error| {
                            panic!(
                                "Definition 3 unexpectedly errored: \
                                         G={:?} genesis={} X={:?} cp={:?} error={:?}",
                                entries, context_genesis, blocks, chain_parents, error
                            )
                        });

                        assert_eq!(
                            actual, expected,
                            "Definition 3 mismatch: DAG={:?}, genesis={}, \
                                 X={:?}, chain_parents={:?}",
                            entries, context_genesis, blocks, chain_parents
                        );

                        agreement_queries += 1;
                    }

                    // Exhaustively test Definition 4 for every
                    // non-empty subset of context tips.
                    let tips: Vec<u64> = reference_context_tips(&dag, &included).into_iter().collect();

                    for mask in 1usize..(1usize << tips.len()) {
                        let candidates: BTreeSet<u64> = tips
                            .iter()
                            .enumerate()
                            .filter_map(|(index, block)| ((mask & (1usize << index)) != 0).then_some(*block))
                            .collect();

                        let expected = reference_representatives(&dag, &included, context_genesis, &candidates, chain_parents);

                        let actual = context.representatives(&candidates);

                        match expected {
                            Some(expected_representatives) => {
                                assert_eq!(
                                    actual,
                                    Ok(expected_representatives),
                                    "Definition 4 mismatch: DAG={:?}, \
                                         genesis={}, candidates={:?}, cp={:?}",
                                    entries,
                                    context_genesis,
                                    candidates,
                                    chain_parents
                                );
                            }
                            None => {
                                assert_eq!(
                                    actual,
                                    Err(AgreementError::CandidateSetDoesNotAgree),
                                    "Non-agreeing tip set accepted: DAG={:?}, \
                                         genesis={}, candidates={:?}, cp={:?}",
                                    entries,
                                    context_genesis,
                                    candidates,
                                    chain_parents
                                );
                            }
                        }

                        representative_queries += 1;
                    }
                }
            });
        }

        assert!(assignment_count > 0);
        assert!(context_count > 0);
        assert!(agreement_queries > 0);
        assert!(representative_queries > 0);

        eprintln!(
            "Agreement exhaustive audit: DAGs={}, chain_parent_assignments={}, \
             contexts={}, Definition3_queries={}, Definition4_queries={}",
            generated_dags.len(),
            assignment_count,
            context_count,
            agreement_queries,
            representative_queries,
        );
    }

    #[test]
    fn genesis_agrees_with_its_first_chain_child() {
        let dag = DagSnapshot::new([(0u64, vec![]), (1, vec![0])]).unwrap();

        let included = all_blocks(&dag);
        let chain_parents = BTreeMap::from([(1, 0)]);

        let context = AgreementContext::new(&dag, &included, 0, &chain_parents).unwrap();

        assert_eq!(context.agrees(&BTreeSet::from([0, 1])), Ok(true),);

        assert_eq!(context.agrees(&BTreeSet::from([0])), Ok(true),);
    }

    #[test]
    fn blocks_on_the_same_chain_branch_agree() {
        let dag = branch_dag();
        let included = all_blocks(&dag);
        let chain_parents = branch_chain_parents();

        let context = AgreementContext::new(&dag, &included, 0, &chain_parents).unwrap();

        assert_eq!(context.agrees(&BTreeSet::from([4, 6])), Ok(true),);
    }

    #[test]
    fn blocks_on_different_chain_branches_disagree() {
        let dag = branch_dag();
        let included = all_blocks(&dag);
        let chain_parents = branch_chain_parents();

        let context = AgreementContext::new(&dag, &included, 0, &chain_parents).unwrap();

        assert_eq!(context.agrees(&BTreeSet::from([4, 5])), Ok(false),);
    }

    #[test]
    fn computes_definition_four_representatives() {
        let dag = DagSnapshot::new([(0u64, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![1]), (4, vec![2])]).unwrap();

        let included = all_blocks(&dag);
        let chain_parents = BTreeMap::from([(1, 0), (2, 0), (3, 1), (4, 2)]);

        let context = AgreementContext::new(&dag, &included, 0, &chain_parents).unwrap();

        assert_eq!(context.representatives(&BTreeSet::from([3])), Ok(BTreeSet::from([1, 3])),);
    }

    #[test]
    fn rejects_candidate_tips_that_do_not_agree() {
        let dag = branch_dag();
        let included = all_blocks(&dag);
        let chain_parents = branch_chain_parents();

        let context = AgreementContext::new(&dag, &included, 0, &chain_parents).unwrap();

        assert_eq!(context.representatives(&BTreeSet::from([5, 6])), Err(AgreementError::CandidateSetDoesNotAgree),);
    }

    #[test]
    fn agreement_is_relative_to_the_context_genesis() {
        let dag = DagSnapshot::new([(0u64, vec![]), (1, vec![0]), (2, vec![1]), (3, vec![1]), (4, vec![2]), (5, vec![3])]).unwrap();

        let chain_parents = BTreeMap::from([(1, 0), (2, 1), (3, 1), (4, 2), (5, 3)]);

        let included = dag.future(1);

        let context = AgreementContext::new(&dag, &included, 1, &chain_parents).unwrap();

        assert_eq!(context.agrees(&BTreeSet::from([2, 4])), Ok(true),);

        assert_eq!(context.agrees(&BTreeSet::from([4, 5])), Ok(false),);
    }

    #[test]
    fn chain_path_outside_context_is_disagreement_not_an_error() {
        let dag = DagSnapshot::new([(0u64, vec![]), (1, vec![0]), (2, vec![1]), (3, vec![0]), (4, vec![2, 3])]).unwrap();

        // Block 4 is a DAG descendant of 1 through block 2,
        // but its selected chain-parent is block 3, outside future(1).
        let chain_parents = BTreeMap::from([(1, 0), (2, 1), (3, 0), (4, 3)]);

        let included = dag.future(1);

        let context = AgreementContext::new(&dag, &included, 1, &chain_parents).unwrap();

        assert_eq!(context.first_chain_successor_after(4), Ok(None),);

        assert_eq!(context.agrees(&BTreeSet::from([4])), Ok(false),);
    }

    #[test]
    fn rejects_missing_chain_parent_information() {
        let dag = DagSnapshot::new([(0u64, vec![]), (1, vec![0])]).unwrap();

        let included = all_blocks(&dag);
        let chain_parents = BTreeMap::new();
        let context = AgreementContext::new(&dag, &included, 0, &chain_parents).unwrap();

        assert_eq!(context.agrees(&BTreeSet::from([1])), Err(AgreementError::MissingChainParent),);
    }

    #[test]
    fn rejects_chain_parent_that_is_not_a_dag_parent() {
        let dag = DagSnapshot::new([(0u64, vec![]), (1, vec![0]), (2, vec![1])]).unwrap();

        let included = all_blocks(&dag);
        let invalid_chain_parents = BTreeMap::from([(1, 0), (2, 0)]);

        let context = AgreementContext::new(&dag, &included, 0, &invalid_chain_parents).unwrap();

        assert_eq!(context.agrees(&BTreeSet::from([2])), Err(AgreementError::InvalidChainParent),);
    }

    #[test]
    fn rejects_context_with_multiple_roots() {
        let dag = DagSnapshot::new([(0u64, vec![]), (1, vec![]), (2, vec![0, 1])]).unwrap();

        let included = all_blocks(&dag);

        assert!(matches!(AgreementContext::new(&dag, &included, 0, &BTreeMap::new(),), Err(AgreementError::InvalidDagContext),));
    }
}
