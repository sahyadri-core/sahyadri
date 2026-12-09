//! Ashwa: Sahyadri's consensus orchestration layer.
//!
//! Ashwa coordinates DAG context construction, DAGKnight ordering,
//! canonical ordered mergesets, and validation of the resulting order.
//!
//! Live virtual sink and parent selection now consume Ashwa ORDER-DAG
//! results. Legacy finality and compatibility metadata remain during
//! the staged migration of their downstream consumers.

pub mod dag_context;
pub mod errors;
pub mod orchestrator;
pub mod ordering;
pub mod relations_loader;
pub mod shadow;
pub mod state_projection;
pub mod validation;

pub use dag_context::DagContext;
pub use errors::{AshwaError, DagContextError};
pub use orchestrator::AshwaOrchestrator;
pub use ordering::{AshwaBlockConsensusResult, AshwaHashOrder, AshwaMergesetError, AshwaOrderingResult};
pub use relations_loader::{AshwaOriginalParentsReader, DagParentReader, RelationsDagLoadError, RelationsDagLoader};
pub use shadow::{AshwaCandidateShadowResult, AshwaPreparedCandidate, AshwaShadowError, AshwaShadowResult, AshwaShadowRunner};
pub use validation::{AshwaValidationError, validate_order_result};

pub mod daa;
pub mod depth;
pub mod daa_asert;
