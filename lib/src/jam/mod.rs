/// Gray Paper protocol authenticated by this JAM engine.
pub const PROTOCOL_VERSION: &str = "0.8.1";

pub mod chain_spec;
pub mod codec;
pub mod crypto;
pub mod finality;
pub mod metadata;
pub mod net;
pub mod params;
pub mod state;
#[cfg(test)]
mod test_support;
pub mod tree;
pub mod trie;
pub mod types;
pub mod verify;
