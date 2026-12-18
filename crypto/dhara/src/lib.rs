//! Dhara: streaming, bounded-memory sumcheck research engine for Sahyadri.
//! Status: M0 (spec + baseline benchmark). Not used by consensus.
pub mod metrics;
pub mod field;
pub mod trace;
// pub mod zerocheck; -- old binary-field scaffold, replaced by Neo/SuperNeo design, moved aside below
pub mod sumcheck;
// pub mod commitment; -- old binary-field scaffold, replaced by Neo/SuperNeo design, moved aside below
pub mod endpoint;
pub mod verifier;
pub mod ring;
pub mod embed;
pub mod commit;
pub mod rlc_reduce;
pub mod ccs_reduce;
pub mod decomp_reduce;
pub mod fold;
pub mod transcript;
pub mod pof;
pub mod poseidon2;
pub mod sparse;
pub mod merkle;
pub mod ivc;
pub mod params;
pub mod codec;
pub mod engine;
pub mod terminal;
pub mod poseidon2_sponge;
pub mod genesis_terminal;
pub mod epoch_terminal;
