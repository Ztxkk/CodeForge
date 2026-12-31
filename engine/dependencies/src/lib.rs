//! Third-party dependencies: what a project declares, and which of it is known to be vulnerable.

mod audit;
mod manifests;

pub use audit::{AuditError, Auditor, OSV_ENDPOINT, Vulnerability};
pub use manifests::{Dependency, Ecosystem, go_module, parse, rust_crate};
