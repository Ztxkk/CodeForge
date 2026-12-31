//! Rule engine: YAML rule packs, their validation, and matching.
//!
//! A rule combines metadata with one or more matchers. Matchers work on the IR (`call`,
//! `assign`, `credential`, `function`), on data flow (`taint`), on the syntax tree (`query`),
//! on text (`regex`), or name a check implemented in Rust (`native`). The built-in packs use
//! the same format as user packs. See `docs/rule-development.md`.

mod matching;
mod model;
mod pattern;
mod ruleset;

pub use matching::{MatchInput, RuleMatch};
pub use model::*;
pub use pattern::PathPattern;
pub use ruleset::{LanguageModel, RuleError, RuleSet};
