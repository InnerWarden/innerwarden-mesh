//! innerwarden-mesh — Collaborative defense network for Inner Warden.
//!
//! Nodes share threat signals using a game-theory-based trust model.
//! Attacking one node protects all others. No signal causes immediate
//! action — everything goes through a staging pool with reputation-weighted
//! scoring and TTL-based auto-reversal.

pub mod config;
pub mod crypto;
pub mod hybrid;
pub mod module;
pub mod node;
pub mod peer;
pub mod persistence;
pub mod signal;
pub mod staging;
pub mod tls;
pub mod transport;
pub mod validation;

// Re-export main types for convenience
pub use config::MeshConfig;
pub use node::{AdvisorySuppression, MeshNode, MeshTickResult, PeerSummary};
pub use signal::{SuppressionSignal, ThreatSignal};
