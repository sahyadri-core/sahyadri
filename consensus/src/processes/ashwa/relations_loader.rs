//! Read-only adapter from Sahyadri RelationsStore to an Ashwa DAG context.
//!
//! Loads the complete ancestor closure of supplied tips, stopping at
//! an explicit anchor. Resource limits are enforced before constructing
//! the immutable DagSnapshot.
//!
//! This module does not modify legacy ordering state or consensus storage.

use std::collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque};

use sahyadri_consensus_core::blockhash::BlockHashes;
use sahyadri_database::prelude::StoreError;
use sahyadri_hashes::Hash;

use crate::{
    model::stores::{ashwa_relations::AshwaRelationsStoreReader, relations::RelationsStoreReader},
    processes::dagknight::{DagSnapshot, DagSnapshotError},
};

use super::{DagContext, DagContextError};

/// Fixed protocol window limits for local Ashwa DAG ordering contexts.
pub const ASHWA_MAX_WINDOW_BLOCKS: usize = 20_000;
pub const ASHWA_MAX_WINDOW_PARENT_EDGES: usize = 100_000;
pub const ASHWA_ORDER_CACHE_BYTES: usize = 64 * 1024 * 1024;

/// Resolves the nearest common dominator anchor for `tips` by walking backward
/// in strict reverse-topological `dag_score` order until the active frontier
/// collapses to a single block.
pub fn find_common_dominator_anchor<R, M, I>(
    relations: &R,
    metrics: &M,
    fallback_anchor: Hash,
    tips: I,
    max_blocks: usize,
) -> Result<Hash, RelationsDagLoadError>
where
    R: DagParentReader,
    M: crate::model::stores::ashwa_metrics::AshwaMetricsStoreReader,
    I: IntoIterator<Item = Hash>,
{
    if max_blocks == 0 {
        return Err(RelationsDagLoadError::InvalidBlockLimit);
    }

    let mut frontier = BTreeSet::new();
    let mut visited = BTreeSet::new();
    let mut heap = BinaryHeap::<(u64, bool, Hash)>::new();

    for tip in tips {
        if visited.insert(tip) {
            if visited.len() > max_blocks {
                return Err(RelationsDagLoadError::BlockLimitExceeded { limit: max_blocks });
            }
            let score = if tip == fallback_anchor {
                0
            } else {
                match metrics.get_metrics(tip) {
                    Ok(m) => m.dag_score,
                    Err(StoreError::KeyNotFound(_)) => return Err(RelationsDagLoadError::TipNotFound(tip)),
                    Err(e) => return Err(RelationsDagLoadError::Store(e)),
                }
            };
            frontier.insert(tip);
            heap.push((score, tip != fallback_anchor, tip));
        }
    }

    if frontier.is_empty() {
        return Err(RelationsDagLoadError::EmptyTips);
    }

    while frontier.len() > 1 {
        let Some((_, _, current)) = heap.pop() else {
            break;
        };
        if !frontier.remove(&current) {
            continue;
        }
        if current == fallback_anchor {
            frontier.insert(current);
            break;
        }
        let parents = match relations.get_parents(current) {
            Ok(p) => p,
            Err(StoreError::KeyNotFound(_)) => {
                return Err(RelationsDagLoadError::MissingParent { block: current, parent: current });
            }
            Err(e) => return Err(RelationsDagLoadError::Store(e)),
        };
        if parents.is_empty() {
            return Err(RelationsDagLoadError::DisconnectedFromAnchor { block: current });
        }
        for &parent in parents.iter() {
            if visited.insert(parent) {
                if visited.len() > max_blocks {
                    return Err(RelationsDagLoadError::BlockLimitExceeded { limit: max_blocks });
                }
                let score = if parent == fallback_anchor {
                    0
                } else {
                    match metrics.get_metrics(parent) {
                        Ok(m) => m.dag_score,
                        Err(StoreError::KeyNotFound(_)) => {
                            return Err(RelationsDagLoadError::MissingParent { block: current, parent });
                        }
                        Err(e) => return Err(RelationsDagLoadError::Store(e)),
                    }
                };
                frontier.insert(parent);
                heap.push((score, parent != fallback_anchor, parent));
            }
        }
    }

    frontier.into_iter().next().ok_or(RelationsDagLoadError::EmptyTips)
}

/// Errors encountered while building an Ashwa DAG from stored relations.
#[derive(Debug)]
pub enum RelationsDagLoadError {
    InvalidBlockLimit,
    EmptyTips,
    DuplicateTip(Hash),

    AnchorNotFound(Hash),
    TipNotFound(Hash),
    MissingParent { block: Hash, parent: Hash },
    DisconnectedFromAnchor { block: Hash },
    DuplicateParent { block: Hash, parent: Hash },

    BlockLimitExceeded { limit: usize },
    ParentEdgeLimitExceeded { limit: usize },

    WrongAnchorRoot { expected: Hash, actual: Option<Hash> },
    TipSetMismatch,

    Store(StoreError),
    InvalidSnapshot(DagSnapshotError<Hash>),
    InvalidContext(DagContextError<Hash>),
}

/// Minimal read-only interface required to reconstruct a DAG.
pub trait DagParentReader {
    fn get_parents(&self, hash: Hash) -> Result<BlockHashes, StoreError>;
    fn has(&self, hash: Hash) -> Result<bool, StoreError>;
}

/// Adapter preserving compatibility with the mutable legacy relations store.
impl<T: RelationsStoreReader + ?Sized> DagParentReader for T {
    fn get_parents(&self, hash: Hash) -> Result<BlockHashes, StoreError> {
        RelationsStoreReader::get_parents(self, hash)
    }

    fn has(&self, hash: Hash) -> Result<bool, StoreError> {
        RelationsStoreReader::has(self, hash)
    }
}

/// Adapter exposing immutable original Ashwa parent topology to the DAG loader.
pub struct AshwaOriginalParentsReader<'a, R: AshwaRelationsStoreReader + ?Sized> {
    store: &'a R,
}

impl<'a, R: AshwaRelationsStoreReader + ?Sized> AshwaOriginalParentsReader<'a, R> {
    pub fn new(store: &'a R) -> Self {
        Self { store }
    }
}

impl<R: AshwaRelationsStoreReader + ?Sized> DagParentReader for AshwaOriginalParentsReader<'_, R> {
    fn get_parents(&self, hash: Hash) -> Result<BlockHashes, StoreError> {
        AshwaRelationsStoreReader::get_parents(self.store, hash)
    }

    fn has(&self, hash: Hash) -> Result<bool, StoreError> {
        AshwaRelationsStoreReader::has(self.store, hash)
    }
}

// Sealed marker: cached ordering is only enabled for the append-only
// original-parent store, never the mutable legacy RelationsStore adapter.
mod append_only_parent_reader_sealed {
    pub(crate) trait Sealed {}
}

pub(crate) trait AppendOnlyAshwaParentReader: DagParentReader + append_only_parent_reader_sealed::Sealed {}

impl<'a, R: AshwaRelationsStoreReader + ?Sized> append_only_parent_reader_sealed::Sealed for AshwaOriginalParentsReader<'a, R> {}

impl<'a, R: AshwaRelationsStoreReader + ?Sized> AppendOnlyAshwaParentReader for AshwaOriginalParentsReader<'a, R> {}

/// Bounded read-only loader for a local Ashwa DAG context.
///
/// `max_blocks` includes the anchor.
/// `max_parent_edges` includes edges whose parent is the anchor.
#[derive(Clone, Debug)]
pub struct RelationsDagLoader {
    anchor: Hash,
    max_blocks: usize,
    max_parent_edges: usize,
}

impl RelationsDagLoader {
    pub fn new(anchor: Hash, max_blocks: usize, max_parent_edges: usize) -> Self {
        Self { anchor, max_blocks, max_parent_edges }
    }

    /// Returns the configured context anchor.
    pub fn anchor(&self) -> Hash {
        self.anchor
    }

    /// Maximum number of blocks allowed in a loaded context.
    /// The anchor is included in this limit.
    pub(crate) fn max_blocks(&self) -> usize {
        self.max_blocks
    }

    /// Maximum number of parent edges allowed in a loaded context.
    pub(crate) fn max_parent_edges(&self) -> usize {
        self.max_parent_edges
    }

    /// Loads the complete ancestor closure of the supplied tips.
    ///
    /// Every traversed branch must connect to `anchor`.
    /// The anchor is included as the unique root, but its own stored
    /// parents are deliberately not traversed.
    ///
    /// The supplied tips must exactly match the maximal blocks of
    /// the resulting snapshot.
    pub fn load<R, I>(&self, relations: &R, tips: I) -> Result<DagContext<Hash>, RelationsDagLoadError>
    where
        R: DagParentReader,
        I: IntoIterator<Item = Hash>,
    {
        self.load_with_reserved_parent_edges(relations, tips, 0)
    }

    /// Loads a DAG while reserving part of the parent-edge budget
    /// for edges that are represented outside the stored ancestor DAG.
    pub(crate) fn load_with_reserved_parent_edges<R, I>(
        &self,
        relations: &R,
        tips: I,
        reserved_parent_edges: usize,
    ) -> Result<DagContext<Hash>, RelationsDagLoadError>
    where
        R: DagParentReader,
        I: IntoIterator<Item = Hash>,
    {
        if self.max_blocks == 0 {
            return Err(RelationsDagLoadError::InvalidBlockLimit);
        }

        if reserved_parent_edges > self.max_parent_edges {
            return Err(RelationsDagLoadError::ParentEdgeLimitExceeded { limit: self.max_parent_edges });
        }

        let mut supplied_tips = BTreeSet::new();

        for tip in tips {
            if !supplied_tips.insert(tip) {
                return Err(RelationsDagLoadError::DuplicateTip(tip));
            }

            // Every supplied tip must be included in the DAG.
            // The anchor is also included unless it is itself one
            // of the supplied tips.
            let minimum_required_blocks = supplied_tips
                .len()
                .checked_add(usize::from(!supplied_tips.contains(&self.anchor)))
                .ok_or(RelationsDagLoadError::BlockLimitExceeded { limit: self.max_blocks })?;

            if minimum_required_blocks > self.max_blocks {
                return Err(RelationsDagLoadError::BlockLimitExceeded { limit: self.max_blocks });
            }
        }

        if supplied_tips.is_empty() {
            return Err(RelationsDagLoadError::EmptyTips);
        }

        if !relations.has(self.anchor).map_err(RelationsDagLoadError::Store)? {
            return Err(RelationsDagLoadError::AnchorNotFound(self.anchor));
        }

        // The anchor is always included, even though its parents
        // are intentionally outside this local context.
        let mut entries = BTreeMap::<Hash, Vec<Hash>>::new();
        entries.insert(self.anchor, Vec::new());

        let mut discovered = BTreeSet::from([self.anchor]);
        let mut pending = VecDeque::<(Hash, Option<Hash>)>::new();

        for &tip in &supplied_tips {
            if discovered.insert(tip) {
                if discovered.len() > self.max_blocks {
                    return Err(RelationsDagLoadError::BlockLimitExceeded { limit: self.max_blocks });
                }

                pending.push_back((tip, None));
            }
        }

        let mut parent_edge_count = reserved_parent_edges;

        while let Some((block, discovered_from)) = pending.pop_front() {
            if block == self.anchor {
                continue;
            }

            let stored_parents = match relations.get_parents(block) {
                Ok(parents) => parents,

                Err(StoreError::KeyNotFound(_)) => {
                    let missing_error = match discovered_from {
                        Some(source) => RelationsDagLoadError::MissingParent { block: source, parent: block },
                        None => RelationsDagLoadError::TipNotFound(block),
                    };

                    return Err(missing_error);
                }

                Err(error) => return Err(RelationsDagLoadError::Store(error)),
            };

            if stored_parents.is_empty() {
                return Err(RelationsDagLoadError::DisconnectedFromAnchor { block });
            }

            let mut unique_parents = BTreeSet::new();

            for &parent in stored_parents.iter() {
                if !unique_parents.insert(parent) {
                    return Err(RelationsDagLoadError::DuplicateParent { block, parent });
                }
            }

            parent_edge_count = parent_edge_count
                .checked_add(stored_parents.len())
                .ok_or(RelationsDagLoadError::ParentEdgeLimitExceeded { limit: self.max_parent_edges })?;

            if parent_edge_count > self.max_parent_edges {
                return Err(RelationsDagLoadError::ParentEdgeLimitExceeded { limit: self.max_parent_edges });
            }

            let parents: Vec<Hash> = unique_parents.into_iter().collect();

            entries.insert(block, parents.clone());

            for parent in parents {
                if discovered.insert(parent) {
                    if discovered.len() > self.max_blocks {
                        return Err(RelationsDagLoadError::BlockLimitExceeded { limit: self.max_blocks });
                    }

                    pending.push_back((parent, Some(block)));
                }
            }
        }

        // DagSnapshot performs cycle detection and verifies that
        // every referenced parent exists in the constructed snapshot.
        let snapshot = DagSnapshot::new(entries.into_iter()).map_err(RelationsDagLoadError::InvalidSnapshot)?;

        if snapshot.genesis() != Some(self.anchor) {
            return Err(RelationsDagLoadError::WrongAnchorRoot { expected: self.anchor, actual: snapshot.genesis() });
        }

        let context = DagContext::from_snapshot(snapshot).map_err(RelationsDagLoadError::InvalidContext)?;

        // No unrequested maximal block may silently enter this context,
        // and no supplied tip may be an ancestor of another supplied tip.
        let actual_tips: BTreeSet<Hash> = context.tips().into_iter().collect();

        if actual_tips != supplied_tips {
            return Err(RelationsDagLoadError::TipSetMismatch);
        }

        Ok(context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use sahyadri_consensus_core::blockhash::{BlockHashes, ORIGIN};

    use crate::{model::stores::relations::MemoryRelationsStore, processes::relations::RelationsStoreExtensions};

    fn hash(value: u64) -> Hash {
        Hash::from(value)
    }

    fn insert(relations: &mut MemoryRelationsStore, block: Hash, parents: Vec<Hash>) {
        relations.insert(block, BlockHashes::new(parents)).unwrap();
    }

    fn fixture() -> (MemoryRelationsStore, Hash, Hash, Hash) {
        let mut relations = MemoryRelationsStore::new();

        let genesis = hash(1);
        let left = hash(2);
        let right = hash(3);
        let merge = hash(4);
        let left_tip = hash(5);
        let right_tip = hash(6);

        insert(&mut relations, ORIGIN, vec![]);
        insert(&mut relations, genesis, vec![ORIGIN]);
        insert(&mut relations, left, vec![genesis]);
        insert(&mut relations, right, vec![genesis]);
        insert(&mut relations, merge, vec![left, right]);
        insert(&mut relations, left_tip, vec![merge]);
        insert(&mut relations, right_tip, vec![merge]);

        (relations, genesis, left_tip, right_tip)
    }

    #[test]
    fn loads_complete_ancestor_dag_from_origin_anchor() {
        let (relations, genesis, left_tip, right_tip) = fixture();

        let loader = RelationsDagLoader::new(ORIGIN, 100, 100);

        let context = loader.load(&relations, [left_tip, right_tip]).unwrap();

        assert_eq!(context.genesis(), ORIGIN);
        assert_eq!(context.len(), 7);

        assert!(context.dag().contains(genesis));

        assert_eq!(context.tips().into_iter().collect::<BTreeSet<_>>(), BTreeSet::from([left_tip, right_tip]));

        assert_eq!(context.dag().parents_of(genesis).unwrap(), &BTreeSet::from([ORIGIN]));
    }

    #[test]
    fn enforces_maximum_block_count() {
        let (relations, _, left_tip, right_tip) = fixture();

        let loader = RelationsDagLoader::new(ORIGIN, 6, 100);

        assert!(matches!(loader.load(&relations, [left_tip, right_tip]), Err(RelationsDagLoadError::BlockLimitExceeded { limit: 6 })));
    }

    #[test]
    fn rejects_excessive_tip_iterator_before_consuming_all_tips() {
        let (relations, _, left_tip, right_tip) = fixture();

        let loader = RelationsDagLoader::new(ORIGIN, 2, 100);

        let mut consumed = 0usize;

        let tips = std::iter::from_fn(|| {
            consumed += 1;

            match consumed {
                1 => Some(left_tip),
                2 => Some(right_tip),
                _ => panic!("Loader consumed tips beyond its block limit"),
            }
        });

        assert!(matches!(loader.load(&relations, tips), Err(RelationsDagLoadError::BlockLimitExceeded { limit: 2 })));

        assert_eq!(consumed, 2, "Loader should stop as soon as the minimum required block count exceeds its limit",);
    }

    #[test]
    fn enforces_maximum_parent_edge_count() {
        let (relations, _, left_tip, right_tip) = fixture();

        let loader = RelationsDagLoader::new(ORIGIN, 100, 6);

        assert!(matches!(
            loader.load(&relations, [left_tip, right_tip]),
            Err(RelationsDagLoadError::ParentEdgeLimitExceeded { limit: 6 })
        ));
    }

    #[test]
    fn rejects_missing_anchor() {
        let relations = MemoryRelationsStore::new();

        let loader = RelationsDagLoader::new(ORIGIN, 100, 100);

        assert!(matches!(
            loader.load(&relations, [hash(1)]),
            Err(RelationsDagLoadError::AnchorNotFound(anchor))
                if anchor == ORIGIN
        ));
    }

    #[test]
    fn rejects_missing_tip_without_losing_typed_error() {
        let mut relations = MemoryRelationsStore::new();

        insert(&mut relations, ORIGIN, vec![]);

        let missing_tip = hash(99);

        let loader = RelationsDagLoader::new(ORIGIN, 100, 100);

        assert!(matches!(
            loader.load(&relations, [missing_tip]),
            Err(RelationsDagLoadError::TipNotFound(found))
                if found == missing_tip
        ));
    }

    #[test]
    fn rejects_branch_disconnected_from_anchor() {
        let mut relations = MemoryRelationsStore::new();

        insert(&mut relations, ORIGIN, vec![]);

        let disconnected = hash(9);
        insert(&mut relations, disconnected, vec![]);

        let loader = RelationsDagLoader::new(ORIGIN, 100, 100);

        assert!(matches!(
            loader.load(&relations, [disconnected]),
            Err(RelationsDagLoadError::DisconnectedFromAnchor {
                block
            }) if block == disconnected
        ));
    }

    #[test]
    fn rejects_missing_parent_reference() {
        let mut relations = MemoryRelationsStore::new();

        insert(&mut relations, ORIGIN, vec![]);

        let block = hash(10);
        let missing_parent = hash(11);

        insert(&mut relations, block, vec![missing_parent]);

        let loader = RelationsDagLoader::new(ORIGIN, 100, 100);

        assert!(matches!(
            loader.load(&relations, [block]),
            Err(RelationsDagLoadError::MissingParent {
                block: found_block,
                parent
            }) if found_block == block && parent == missing_parent
        ));
    }

    #[test]
    fn rejects_cycles_in_stored_relations() {
        let mut relations = MemoryRelationsStore::new();

        insert(&mut relations, ORIGIN, vec![]);

        let a = hash(20);
        let b = hash(21);

        insert(&mut relations, a, vec![ORIGIN, b]);
        insert(&mut relations, b, vec![a]);

        let loader = RelationsDagLoader::new(ORIGIN, 100, 100);

        assert!(matches!(loader.load(&relations, [b]), Err(RelationsDagLoadError::InvalidSnapshot(DagSnapshotError::CycleDetected))));
    }

    #[test]
    fn test_bounded_dominator_window_past_20k_blocks() {
        use crate::model::ashwa_metrics::AshwaMetricsData;
        use crate::model::stores::ashwa_metrics::AshwaMetricsStoreReader;
        use sahyadri_consensus_core::BlueWorkType;

        struct MemMetrics(BTreeMap<Hash, AshwaMetricsData>);
        impl AshwaMetricsStoreReader for MemMetrics {
            fn get_metrics(&self, hash: Hash) -> Result<AshwaMetricsData, StoreError> {
                self.0.get(&hash).copied().ok_or_else(|| StoreError::KeyNotFound(sahyadri_database::prelude::DbKey::new(&[], hash.as_bytes())))
            }
            fn has(&self, hash: Hash) -> Result<bool, StoreError> {
                Ok(self.0.contains_key(&hash))
            }
        }

        struct MemParents(BTreeMap<Hash, BlockHashes>);
        impl DagParentReader for MemParents {
            fn get_parents(&self, hash: Hash) -> Result<BlockHashes, StoreError> {
                self.0.get(&hash).cloned().ok_or(StoreError::KeyNotFound(
                    sahyadri_database::prelude::DbKey::new(&[], hash.as_bytes()),
                ))
            }
            fn has(&self, hash: Hash) -> Result<bool, StoreError> {
                Ok(self.0.contains_key(&hash))
            }
        }

        let origin = Hash::from_u64_word(0);
        let mut parents = BTreeMap::new();
        let mut metrics = BTreeMap::new();
        parents.insert(origin, BlockHashes::new(vec![]));
        metrics.insert(origin, AshwaMetricsData::origin());

        let mut prev = origin;
        for i in 1u64..=25_000 {
            let h = Hash::from_u64_word(i);
            parents.insert(h, BlockHashes::new(vec![prev]));
            metrics.insert(
                h,
                AshwaMetricsData { dag_score: i, cumulative_work: BlueWorkType::from(i), block_work: BlueWorkType::from(1u64) },
            );
            prev = h;
        }

        // Create a multi-parent fork above block 25,000
        let left = Hash::from_u64_word(25_001);
        let right = Hash::from_u64_word(25_002);
        parents.insert(left, BlockHashes::new(vec![prev]));
        parents.insert(right, BlockHashes::new(vec![prev]));
        metrics.insert(
            left,
            AshwaMetricsData { dag_score: 25_001, cumulative_work: BlueWorkType::from(25_001u64), block_work: BlueWorkType::from(1u64) },
        );
        metrics.insert(
            right,
            AshwaMetricsData { dag_score: 25_001, cumulative_work: BlueWorkType::from(25_001u64), block_work: BlueWorkType::from(1u64) },
        );

        let p_reader = MemParents(parents);
        let m_reader = MemMetrics(metrics);

        // Origin-anchored loader must fail past 20k blocks
        let origin_loader = RelationsDagLoader::new(origin, ASHWA_MAX_WINDOW_BLOCKS, ASHWA_MAX_WINDOW_PARENT_EDGES);
        assert!(matches!(
            origin_loader.load(&p_reader, [left, right]),
            Err(RelationsDagLoadError::BlockLimitExceeded { limit: ASHWA_MAX_WINDOW_BLOCKS })
        ));

        // Dominator-anchored loader resolves the fork in 3 blocks at height 25,000+
        let anchor = find_common_dominator_anchor(&p_reader, &m_reader, origin, [left, right], ASHWA_MAX_WINDOW_BLOCKS).unwrap();
        assert_eq!(anchor, prev);
        let bounded_loader = RelationsDagLoader::new(anchor, ASHWA_MAX_WINDOW_BLOCKS, ASHWA_MAX_WINDOW_PARENT_EDGES);
        let ctx = bounded_loader.load(&p_reader, [left, right]).unwrap();
        assert_eq!(ctx.len(), 3);
    }

}
