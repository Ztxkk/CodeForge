//! Shared vocabulary of the CodeForge engine: languages, source positions, findings,
//! configuration and project discovery. This crate has no knowledge of parsers or analyses.

pub mod config;
pub mod discovery;
pub mod finding;
pub mod language;
pub mod source;
pub mod time;

pub use config::{Config, ConfigError};
pub use finding::*;
pub use language::Language;
pub use source::{LineIndex, Span};

/// Interned-style name. Cloning is a reference-count bump, which matters because
/// data-flow states copy names constantly.
pub type Name = std::sync::Arc<str>;
