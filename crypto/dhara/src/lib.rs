//! Dhara: streaming, bounded-memory sumcheck research engine for Sahyadri.
//! Status: M0 (spec + baseline benchmark). Not used by consensus.
pub mod metrics;
pub mod field;
pub mod trace;
pub mod zerocheck;
pub mod sumcheck;
pub mod commitment;
pub mod endpoint;
pub mod verifier;
