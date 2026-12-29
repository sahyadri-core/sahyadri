use cfg_if::cfg_if;

pub mod error;
pub mod state_proof;

cfg_if! {
    if #[cfg(feature = "wasm32-sdk")] {
        pub mod result;
        mod utils;
        pub use utils::*;

        // Account transaction bindings
        mod transaction;
        pub use transaction::*;
    }
}
