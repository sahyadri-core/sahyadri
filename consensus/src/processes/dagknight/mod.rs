//! DAGKnight consensus primitives.
//!
//! This module is intentionally independent of legacy ordering.
//! It provides a deterministic DAG snapshot used by the
//! subsequent DAGKnight ordering, rank and UMC algorithms.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// An immutable, deterministic view of a block DAG.
///
/// Every parent referenced by a block must also exist in this snapshot.
/// Hash ordering is used only for deterministic traversal and tie-breaking.
#[derive(Clone, Debug)]
pub struct DagSnapshot<H: Copy + Ord> {
    // Immutable adjacency is shared by every recursive induced view.
    parents: Arc<BTreeMap<H, BTreeSet<H>>>,
    children: Arc<BTreeMap<H, BTreeSet<H>>>,

    // The blocks visible in this snapshot.
    block_set: Arc<BTreeSet<H>>,

    // None for the complete DAG. Some(sub-DAG blocks) for an induced view.
    // Children are filtered through this set without rebuilding adjacency.
    children_filter: Option<Arc<BTreeSet<H>>>,

    // The visible topological order. Its Hash entries are copied, but the
    // expensive parent/child BTreeMaps and nested BTreeSets are not.
    topological_order: Vec<H>,
}

/// Read-only child adjacency view.
///
/// For a complete DAG this iterates the original child set directly. For an
/// induced parent-closed view it filters that same set against the view's
/// block set without allocating another BTreeSet.
pub struct DagNeighborSet<'a, H: Copy + Ord> {
    all: &'a BTreeSet<H>,
    included: Option<&'a BTreeSet<H>>,
}

impl<'a, H: Copy + Ord> DagNeighborSet<'a, H> {
    pub fn iter(&self) -> impl Iterator<Item = &'a H> + '_ {
        let included = self.included;
        self.all.iter().filter(move |block| included.map_or(true, |set| set.contains(*block)))
    }

    pub fn len(&self) -> usize {
        match self.included {
            None => self.all.len(),
            Some(_) => self.iter().count(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }

    pub fn contains(&self, block: &H) -> bool {
        self.all.contains(block) && self.included.map_or(true, |set| set.contains(block))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DagSnapshotError<H> {
    DuplicateBlock { block: H },
    MissingParent { block: H, parent: H },
    CycleDetected,
    InvalidTopologicalState { block: H },
}

impl<H: Copy + Ord> DagSnapshot<H> {
    pub fn new(input: impl IntoIterator<Item = (H, Vec<H>)>) -> Result<Self, DagSnapshotError<H>> {
        let mut parents = BTreeMap::<H, BTreeSet<H>>::new();

        for (block, block_parents) in input {
            if parents.contains_key(&block) {
                return Err(DagSnapshotError::DuplicateBlock { block });
            }

            parents.insert(block, block_parents.into_iter().collect());
        }

        let mut children = BTreeMap::<H, BTreeSet<H>>::new();

        for block in parents.keys().copied() {
            children.insert(block, BTreeSet::new());
        }

        for (&block, block_parents) in &parents {
            for &parent in block_parents {
                let Some(parent_children) = children.get_mut(&parent) else {
                    return Err(DagSnapshotError::MissingParent { block, parent });
                };

                parent_children.insert(block);
            }
        }

        // Kahn's algorithm. BTreeSet makes the result deterministic.
        let mut indegree = BTreeMap::<H, usize>::new();

        for (&block, block_parents) in &parents {
            indegree.insert(block, block_parents.len());
        }

        let mut ready = BTreeSet::<H>::new();

        for (&block, &degree) in &indegree {
            if degree == 0 {
                ready.insert(block);
            }
        }

        let mut topological_order = Vec::with_capacity(parents.len());

        while let Some(block) = ready.pop_first() {
            topological_order.push(block);

            if let Some(block_children) = children.get(&block) {
                for &child in block_children {
                    let Some(degree) = indegree.get_mut(&child) else {
                        return Err(DagSnapshotError::InvalidTopologicalState { block: child });
                    };

                    *degree = (*degree).checked_sub(1).ok_or(DagSnapshotError::InvalidTopologicalState { block: child })?;

                    if *degree == 0 {
                        ready.insert(child);
                    }
                }
            }
        }

        if topological_order.len() != parents.len() {
            return Err(DagSnapshotError::CycleDetected);
        }

        let block_set: Arc<BTreeSet<H>> = Arc::new(parents.keys().copied().collect());

        Ok(Self { parents: Arc::new(parents), children: Arc::new(children), block_set, children_filter: None, topological_order })
    }

    pub fn contains(&self, block: H) -> bool {
        self.block_set.contains(&block)
    }

    /// Creates a zero-copy induced view for a parent-closed block set.
    ///
    /// Parent and child adjacency maps remain shared with the original DAG.
    /// Only the visible block set and filtered topological order are specific
    /// to this view. Child iteration applies the view filter lazily.
    ///
    /// Returns None if a block is unknown or the set is not parent-closed.
    pub fn induced_parent_closed(&self, included: Arc<BTreeSet<H>>) -> Option<Self> {
        for &block in included.iter() {
            if !self.block_set.contains(&block) {
                return None;
            }

            let block_parents = self.parents.get(&block)?;

            if block_parents.iter().any(|parent| !included.contains(parent)) {
                return None;
            }
        }

        let topological_order: Vec<H> = self.topological_order.iter().copied().filter(|block| included.contains(block)).collect();

        if topological_order.len() != included.len() {
            return None;
        }

        Some(Self {
            parents: Arc::clone(&self.parents),
            children: Arc::clone(&self.children),
            block_set: Arc::clone(&included),
            children_filter: Some(included),
            topological_order,
        })
    }

    /// Returns the unique genesis block of this DAG.
    ///
    /// Returns None if the DAG is empty or has multiple roots.
    pub fn genesis(&self) -> Option<H> {
        let mut roots = self.blocks().filter(|&block| self.parents_of(block).map_or(false, |parents| parents.is_empty()));

        let genesis = roots.next()?;

        if roots.next().is_some() {
            return None;
        }

        Some(genesis)
    }

    pub fn blocks(&self) -> impl Iterator<Item = H> + '_ {
        self.block_set.iter().copied()
    }

    pub fn block_count(&self) -> usize {
        self.block_set.len()
    }

    pub fn parents_of(&self, block: H) -> Option<&BTreeSet<H>> {
        if !self.contains(block) {
            return None;
        }

        self.parents.get(&block)
    }

    pub fn children_of(&self, block: H) -> Option<DagNeighborSet<'_, H>> {
        if !self.contains(block) {
            return None;
        }

        let all = self.children.get(&block)?;

        Some(DagNeighborSet { all, included: self.children_filter.as_deref() })
    }

    pub fn tips(&self) -> Vec<H> {
        self.blocks().filter(|&block| self.children_of(block).map_or(false, |children| children.is_empty())).collect()
    }

    pub fn topological_order(&self) -> &[H] {
        &self.topological_order
    }

    /// Returns true when `ancestor` is in the strict past of `block`.
    pub fn is_ancestor(&self, ancestor: H, block: H) -> bool {
        if ancestor == block || !self.contains(ancestor) || !self.contains(block) {
            return false;
        }

        let mut visited = BTreeSet::new();
        let mut stack = vec![block];

        while let Some(current) = stack.pop() {
            if !visited.insert(current) {
                continue;
            }

            if let Some(current_parents) = self.parents.get(&current) {
                for &parent in current_parents {
                    if parent == ancestor {
                        return true;
                    }

                    stack.push(parent);
                }
            }
        }

        false
    }

    /// Returns true when neither block is an ancestor of the other.
    pub fn are_in_anticone(&self, a: H, b: H) -> bool {
        a != b && self.contains(a) && self.contains(b) && !self.is_ancestor(a, b) && !self.is_ancestor(b, a)
    }

    /// Returns every block incomparable with `block` in the DAG.
    ///
    /// Compute the inclusive past and future once instead of running
    /// a separate graph traversal for every candidate block.
    pub fn anticone(&self, block: H) -> Vec<H> {
        if !self.contains(block) {
            return Vec::new();
        }

        let mut comparable = self.past(block);
        comparable.extend(self.future(block));

        self.blocks().filter(|other| !comparable.contains(other)).collect()
    }

    /// Returns the inclusive past of a block.
    pub fn past(&self, block: H) -> BTreeSet<H> {
        let mut result = BTreeSet::new();
        let mut stack = vec![block];

        while let Some(current) = stack.pop() {
            if !result.insert(current) {
                continue;
            }

            if let Some(current_parents) = self.parents.get(&current) {
                stack.extend(current_parents.iter().copied());
            }
        }

        result
    }

    /// Returns the inclusive future of a block.
    pub fn future(&self, block: H) -> BTreeSet<H> {
        let mut result = BTreeSet::new();

        if !self.contains(block) {
            return result;
        }

        let mut stack = vec![block];

        while let Some(current) = stack.pop() {
            if !result.insert(current) {
                continue;
            }

            if let Some(current_children) = self.children_of(current) {
                stack.extend(current_children.iter().copied());
            }
        }

        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn induced_parent_closed_matches_rebuilt_snapshot() {
        let dag = DagSnapshot::new([
            (0u64, vec![]),
            (1, vec![0]),
            (2, vec![0]),
            (3, vec![1, 2]),
            (4, vec![3]),
            (5, vec![3]),
            (6, vec![]),
            (7, vec![6, 4]),
        ])
        .unwrap();
        for block in dag.blocks().collect::<Vec<_>>() {
            let mut included = dag.past(block);
            included.remove(&block);
            if included.is_empty() {
                continue;
            }
            let fast = dag.induced_parent_closed(std::sync::Arc::new(included.clone())).unwrap();

            assert!(std::sync::Arc::ptr_eq(&fast.parents, &dag.parents), "induced view must share the parent adjacency map");
            assert!(std::sync::Arc::ptr_eq(&fast.children, &dag.children), "induced view must share the child adjacency map");
            let entries =
                included.iter().map(|&b| (b, dag.parents_of(b).unwrap().iter().copied().collect::<Vec<_>>())).collect::<Vec<_>>();
            let slow = DagSnapshot::new(entries).unwrap();
            assert_eq!(fast.topological_order(), slow.topological_order());
            assert_eq!(fast.blocks().collect::<Vec<_>>(), slow.blocks().collect::<Vec<_>>());
            for b in slow.blocks() {
                assert_eq!(fast.parents_of(b), slow.parents_of(b));
                assert_eq!(
                    fast.children_of(b).map(|children| children.iter().copied().collect::<Vec<_>>()),
                    slow.children_of(b).map(|children| children.iter().copied().collect::<Vec<_>>()),
                );
            }
        }
        let mut not_closed = BTreeSet::new();
        not_closed.insert(3u64);
        assert!(dag.induced_parent_closed(std::sync::Arc::new(not_closed)).is_none());
    }

    fn sample_dag() -> DagSnapshot<u64> {
        //       0
        //      / \
        //     1   2
        //      \ /
        //       3
        //      / \
        //     4   5
        DagSnapshot::new([(0, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![1, 2]), (4, vec![3]), (5, vec![3])]).unwrap()
    }

    #[test]
    fn deterministic_topological_order() {
        let dag = sample_dag();

        assert_eq!(dag.topological_order(), &[0, 1, 2, 3, 4, 5]);
    }

    #[test]
    fn detects_ancestry() {
        let dag = sample_dag();

        assert!(dag.is_ancestor(0, 5));
        assert!(dag.is_ancestor(1, 4));
        assert!(!dag.is_ancestor(4, 1));
        assert!(!dag.is_ancestor(3, 3));
    }

    #[test]
    fn detects_anticone() {
        let dag = sample_dag();

        assert!(dag.are_in_anticone(1, 2));
        assert!(dag.are_in_anticone(4, 5));
        assert!(!dag.are_in_anticone(0, 4));
    }

    #[test]
    fn calculates_past_and_future() {
        let dag = sample_dag();

        assert_eq!(dag.past(3), BTreeSet::from([0, 1, 2, 3]));
        assert_eq!(dag.future(3), BTreeSet::from([3, 4, 5]));
    }

    #[test]
    fn finds_tips() {
        let dag = sample_dag();

        assert_eq!(dag.tips(), vec![4, 5]);
    }

    #[test]
    fn rejects_duplicate_blocks() {
        let result = DagSnapshot::new([(1u64, vec![]), (1u64, vec![])]);

        assert_eq!(result.unwrap_err(), DagSnapshotError::DuplicateBlock { block: 1 });
    }

    #[test]
    fn rejects_missing_parent() {
        let result = DagSnapshot::new([(1u64, vec![99])]);

        assert_eq!(result.unwrap_err(), DagSnapshotError::MissingParent { block: 1, parent: 99 });
    }

    #[test]
    fn rejects_cycles() {
        let result = DagSnapshot::new([(1u64, vec![2]), (2u64, vec![1])]);

        assert_eq!(result.unwrap_err(), DagSnapshotError::CycleDetected);
    }
}

pub mod agreement;
pub mod k_coloring;
pub mod order_dag;
pub mod rank;
pub mod tie_breaking;
pub mod umc;

#[cfg(test)]
mod ashwa_graph_query_regression_tests {
    use super::DagSnapshot;

    fn reference_anticone(dag: &DagSnapshot<u64>, block: u64) -> Vec<u64> {
        dag.blocks().filter(|&other| dag.are_in_anticone(block, other)).collect()
    }

    #[test]
    fn optimized_anticone_matches_pairwise_definition() {
        let dags = vec![
            DagSnapshot::new([(0, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![1, 2]), (4, vec![3]), (5, vec![3])]).unwrap(),
            DagSnapshot::new([
                (0, vec![]),
                (1, vec![0]),
                (2, vec![0]),
                (3, vec![1]),
                (4, vec![2]),
                (5, vec![3, 4]),
                (6, vec![1, 2]),
                (7, vec![5, 6]),
            ])
            .unwrap(),
            DagSnapshot::new([(0, vec![]), (1, vec![0]), (2, vec![1]), (3, vec![2]), (4, vec![3])]).unwrap(),
        ];

        for dag in dags {
            for block in dag.blocks() {
                assert_eq!(dag.anticone(block), reference_anticone(&dag, block), "Anticone mismatch for block {block}",);
            }
        }
    }

    #[test]
    fn unknown_block_has_empty_anticone() {
        let dag = DagSnapshot::new([(0u64, vec![]), (1, vec![0]), (2, vec![0])]).unwrap();

        assert!(dag.anticone(99).is_empty());
    }
}
