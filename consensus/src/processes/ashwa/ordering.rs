use std::cmp::Ordering;

use sahyadri_hashes::Hash;

use crate::processes::dagknight::order_dag::{OrderDagDecisions, OrderDagResult};

/// Ashwa's canonical block-hash ordering.
///
/// Hash values are compared lexicographically by their 32 bytes.
/// This is the protocol ordering, not an interpretation as a
/// little-endian integer.
#[derive(Clone, Copy, Debug, Default)]
pub struct AshwaHashOrder;

impl OrderDagDecisions<Hash> for AshwaHashOrder {
    fn compare_hash(&self, left: &Hash, right: &Hash) -> Ordering {
        left.cmp(right)
    }
}

/// Ashwa-owned wrapper around the DAGKnight ORDER-DAG result.
///
/// DAGKnight remains the ordering algorithm. Ashwa owns the
/// protocol-level result boundary and can add Sahyadri-specific
/// consensus metadata without modifying DAGKnight's algorithm API.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AshwaOrderingResult<H: Copy + Ord> {
    dagknight: OrderDagResult<H>,
}

/// Complete per-block consensus result derived from a validated
/// DAGKnight ORDER-DAG execution.
///
/// `chain_parent` is the immediate parent selected by DAGKnight.
/// `ordered_mergeset` contains all blocks in:
///
///     past(block) - past(chain_parent) - {block}
///
/// Their relative order is the canonical ORDER-DAG order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AshwaBlockConsensusResult<H: Copy + Ord> {
    pub chain_parent: Option<H>,
    pub ordered_mergeset: Vec<H>,
}

impl<H: Copy + Ord> AshwaOrderingResult<H> {
    /// Wraps a completed DAGKnight ordering result.
    pub fn from_dagknight(result: OrderDagResult<H>) -> Self {
        Self { dagknight: result }
    }

    /// Provides access to the underlying DAGKnight result.
    pub fn dagknight(&self) -> &OrderDagResult<H> {
        &self.dagknight
    }

    /// Consumes the wrapper and returns the DAGKnight result.
    pub fn into_dagknight(self) -> OrderDagResult<H> {
        self.dagknight
    }

    /// Derives the authoritative per-block Ashwa result from this
    /// validated ORDER-DAG execution.
    ///
    /// The supplied DAG must be the exact context ordered by DAGKnight.
    pub fn block_consensus_result(
        &self,
        dag: &crate::processes::dagknight::DagSnapshot<H>,
        block: H,
    ) -> Result<AshwaBlockConsensusResult<H>, AshwaMergesetError> {
        if !dag.contains(block) || !self.dagknight.order.contains(&block) {
            return Err(AshwaMergesetError::BlockNotInDag);
        }

        let Some(chain_parent) = self.dagknight.chain_parents.get(&block).copied() else {
            // The unique DAG root is the only block without a chain-parent.
            if dag.genesis() == Some(block) {
                return Ok(AshwaBlockConsensusResult { chain_parent: None, ordered_mergeset: Vec::new() });
            }

            return Err(AshwaMergesetError::MissingChainParent);
        };

        let ordered_mergeset =
            canonical_mergeset_without_chain_parent(dag, &self.dagknight.order, &self.dagknight.chain_parents, block)?;

        Ok(AshwaBlockConsensusResult { chain_parent: Some(chain_parent), ordered_mergeset })
    }
}

/// Preserve convenient access to ORDER-DAG fields while making
/// AshwaOrderingResult a distinct protocol-level type.
impl<H: Copy + Ord> std::ops::Deref for AshwaOrderingResult<H> {
    type Target = OrderDagResult<H>;

    fn deref(&self) -> &Self::Target {
        &self.dagknight
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_hash_order_is_lexicographic() {
        let mut lower_bytes = [0xff; 32];
        lower_bytes[0] = 0x10;

        let mut higher_bytes = [0x00; 32];
        higher_bytes[0] = 0x11;

        let lower = Hash::from_bytes(lower_bytes);
        let higher = Hash::from_bytes(higher_bytes);

        assert_eq!(AshwaHashOrder.compare_hash(&lower, &higher), Ordering::Less);

        assert_eq!(AshwaHashOrder.compare_hash(&higher, &lower), Ordering::Greater);

        assert_eq!(AshwaHashOrder.compare_hash(&lower, &lower), Ordering::Equal);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AshwaMergesetError {
    BlockNotInDag,
    MissingChainParent,
    ChainParentNotDirect,
    InvalidDagOrder,
    MissingMergesetMembers,
}

/// Derives the canonical mergeset for `block` from a validated
/// DAGKnight ORDER-DAG result.
///
/// `ordered_blocks` must be the complete ORDER-DAG output for the
/// candidate's DAG context, with the candidate as its unique tip.
///
/// The result excludes:
/// - the block itself;
/// - the block's chain-parent;
/// - every ancestor of the chain-parent.
///
/// Remaining blocks retain their relative ORDER-DAG order.
pub fn canonical_mergeset_without_chain_parent<H>(
    dag: &crate::processes::dagknight::DagSnapshot<H>,
    ordered_blocks: &[H],
    chain_parents: &std::collections::BTreeMap<H, H>,
    block: H,
) -> Result<Vec<H>, AshwaMergesetError>
where
    H: Copy + Ord,
{
    use std::collections::{BTreeMap, BTreeSet};

    if !dag.contains(block) {
        return Err(AshwaMergesetError::BlockNotInDag);
    }

    let direct_parents = dag.parents_of(block).ok_or(AshwaMergesetError::BlockNotInDag)?;

    let chain_parent = chain_parents.get(&block).copied().ok_or(AshwaMergesetError::MissingChainParent)?;

    // The chain-parent must be one of this block's actual DAG parents.
    if !direct_parents.contains(&chain_parent) {
        return Err(AshwaMergesetError::ChainParentNotDirect);
    }

    let block_past = dag.past(block);
    let chain_parent_past = dag.past(chain_parent);

    if !chain_parent_past.is_subset(&block_past) {
        return Err(AshwaMergesetError::InvalidDagOrder);
    }

    // ORDER-DAG must cover the complete context exactly once.
    let dag_blocks: BTreeSet<H> = dag.blocks().collect();

    if ordered_blocks.len() != dag_blocks.len() {
        return Err(AshwaMergesetError::InvalidDagOrder);
    }

    let mut positions = BTreeMap::<H, usize>::new();

    for (position, ordered_block) in ordered_blocks.iter().copied().enumerate() {
        if !dag_blocks.contains(&ordered_block) || positions.insert(ordered_block, position).is_some() {
            return Err(AshwaMergesetError::InvalidDagOrder);
        }
    }

    if positions.len() != dag_blocks.len() {
        return Err(AshwaMergesetError::InvalidDagOrder);
    }

    // Defensive topological-order check. Every parent must precede its child.
    for child in dag_blocks.iter().copied() {
        let child_position = *positions.get(&child).ok_or(AshwaMergesetError::InvalidDagOrder)?;

        let parents = dag.parents_of(child).ok_or(AshwaMergesetError::InvalidDagOrder)?;

        for parent in parents {
            let parent_position = *positions.get(parent).ok_or(AshwaMergesetError::InvalidDagOrder)?;

            if parent_position >= child_position {
                return Err(AshwaMergesetError::InvalidDagOrder);
            }
        }
    }

    let chain_parent_position = *positions.get(&chain_parent).ok_or(AshwaMergesetError::InvalidDagOrder)?;

    let block_position = *positions.get(&block).ok_or(AshwaMergesetError::InvalidDagOrder)?;

    if chain_parent_position >= block_position {
        return Err(AshwaMergesetError::InvalidDagOrder);
    }

    // past(B) - past(chain_parent(B)) - {B}
    let mut expected_mergeset: BTreeSet<H> = block_past.difference(&chain_parent_past).copied().collect();

    expected_mergeset.remove(&block);

    // Preserve the relative order produced by ORDER-DAG.
    let mut mergeset = Vec::with_capacity(expected_mergeset.len());

    for ordered_block in ordered_blocks.iter().copied() {
        if expected_mergeset.remove(&ordered_block) {
            mergeset.push(ordered_block);
        }
    }

    // Never silently omit a block from state-transition processing.
    if !expected_mergeset.is_empty() {
        return Err(AshwaMergesetError::MissingMergesetMembers);
    }

    Ok(mergeset)
}

#[cfg(test)]
mod canonical_mergeset_tests {
    use super::*;
    use crate::processes::dagknight::DagSnapshot;
    use std::collections::BTreeMap;

    #[test]
    fn canonical_mergeset_excludes_chain_parent_history() {
        //       0
        //      / \
        //     1   2
        //     |   |
        //     3   4
        //      \ /
        //       5
        let dag = DagSnapshot::new([(0u64, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![1]), (4, vec![2]), (5, vec![3, 4])]).unwrap();

        // The selected chain-parent of 5 is 3.
        let chain_parents = BTreeMap::from([(5u64, 3u64)]);

        // A valid topological ORDER-DAG result for this context.
        let order = vec![0, 2, 4, 1, 3, 5];

        let mergeset = canonical_mergeset_without_chain_parent(&dag, &order, &chain_parents, 5).unwrap();

        // past(5) - past(3) - {5} = {2, 4}
        // Their relative order is preserved from ORDER-DAG.
        assert_eq!(mergeset, vec![2, 4]);
    }

    #[test]
    fn rejects_a_chain_parent_that_is_not_a_direct_parent() {
        let dag = DagSnapshot::new([(0u64, vec![]), (1, vec![0]), (2, vec![0]), (3, vec![1, 2])]).unwrap();

        let chain_parents = BTreeMap::from([(3u64, 0u64)]);
        let order = vec![0, 1, 2, 3];

        let result = canonical_mergeset_without_chain_parent(&dag, &order, &chain_parents, 3);

        assert_eq!(result, Err(AshwaMergesetError::ChainParentNotDirect));
    }
}
