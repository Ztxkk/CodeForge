//! Semantic analysis.
//!
//! * [`resolve`] links every use of a name to its declaration within one file.
//! * [`Context`] answers questions about a resolved file: canonical call paths, constant
//!   values, and what a call refers to.
//! * [`FileSymbols`] is the compact interface of a file that other files need.
//! * [`ProjectIndex`] combines the symbols of all files to resolve imports and calls, and
//!   to build the dependency graph.

mod context;
mod index;
mod resolve;
mod symbols;

pub use context::{Callee, Context};
pub use index::{DependencyGraph, FunctionKey, Package, ProjectIndex, SourceUnit};
pub use resolve::resolve;
pub use symbols::{FileSymbols, FunctionSymbol, TypeSymbol, file_symbols};

/// Joins path separators of all languages into one form: `std::fs::read` becomes `std.fs.read`.
pub fn normalize_path(path: &str) -> String {
    path.replace("::", ".").replace("->", ".").replace('\\', ".").trim_start_matches('.').to_string()
}
