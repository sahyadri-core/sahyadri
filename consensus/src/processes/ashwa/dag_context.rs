use crate::processes::dagknight::{DagSnapshot, DagSnapshotError};

use super::errors::DagContextError;

/// Validated immutable DAG input for Ashwa.
///
/// The context requires a non-empty DAG with exactly one genesis.
#[derive(Clone, Debug)]
pub struct DagContext<H: Copy + Ord> {
    snapshot: DagSnapshot<H>,
}

impl<H: Copy + Ord> DagContext<H> {
    /// Constructs a context from `(block, parents)` entries.
    pub fn new(entries: impl IntoIterator<Item = (H, Vec<H>)>) -> Result<Self, DagContextError<H>> {
        let snapshot = DagSnapshot::new(entries).map_err(DagContextError::InvalidSnapshot)?;

        Self::from_snapshot(snapshot)
    }

    /// Wraps an existing DAG snapshot after validating its genesis.
    pub fn from_snapshot(snapshot: DagSnapshot<H>) -> Result<Self, DagContextError<H>> {
        if snapshot.genesis().is_none() {
            return Err(DagContextError::MissingUniqueGenesis);
        }

        Ok(Self { snapshot })
    }

    /// Returns the immutable DAG snapshot.
    pub fn dag(&self) -> &DagSnapshot<H> {
        &self.snapshot
    }

    /// Returns the unique genesis guaranteed by this context.
    pub fn genesis(&self) -> H {
        self.snapshot.genesis().expect("DagContext invariant: unique genesis was validated")
    }

    pub fn len(&self) -> usize {
        self.snapshot.blocks().count()
    }

    pub fn tips(&self) -> Vec<H> {
        self.snapshot.tips()
    }
}

// Keep the snapshot error type visible through this module's API.
impl<H: Copy + Ord> From<DagSnapshotError<H>> for DagContextError<H> {
    fn from(error: DagSnapshotError<H>) -> Self {
        Self::InvalidSnapshot(error)
    }
}
