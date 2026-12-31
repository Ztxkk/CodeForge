//! Control-flow graphs and the data-flow analyses that run on them.
//!
//! * [`Cfg`] — control-flow graph of one function.
//! * [`solve`] — generic forward solver; [`liveness`] — backward liveness for dead stores.
//! * [`taint`] — flow-sensitive propagation inside a function. It produces compact
//!   [`taint::FunctionFacts`] instead of findings.
//! * [`interproc`] — connects the facts of all functions along the call graph.
//! * [`resource`] — tracks files, connections and heap memory along all paths.

mod bitset;
pub mod cfg;
pub mod interproc;
pub mod liveness;
pub mod resource;
pub mod solve;
pub mod taint;

pub use cfg::{BlockId, Cfg, Edge, Op};
