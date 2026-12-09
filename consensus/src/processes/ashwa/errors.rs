use crate::processes::dagknight::{DagSnapshotError, order_dag::OrderDagError};

use super::validation::AshwaValidationError;

/// Errors while constructing a validated DAG context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DagContextError<H> {
    InvalidSnapshot(DagSnapshotError<H>),
    MissingUniqueGenesis,
}

/// Errors returned by the Ashwa orchestration boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AshwaError {
    DagKnight(OrderDagError),
    InvalidOrdering(AshwaValidationError),
}
