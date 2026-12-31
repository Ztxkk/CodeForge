use crate::{Capabilities, Frontend, Support};
use codeforge_core::Language;

/// SQL is analysed on its syntax tree with AST and pattern rules. It has no functions,
/// variables or control flow in the sense of the IR.
pub struct Sql;

impl Frontend for Sql {
    fn language(&self) -> Language {
        Language::Sql
    }

    fn grammar(&self, _path: &str) -> tree_sitter::Language {
        tree_sitter_sequel::LANGUAGE.into()
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            syntax: Support::Partial,
            symbols: Support::None,
            control_flow: Support::None,
            data_flow: Support::None,
            cross_file: Support::None,
            types: Support::None,
            limitations: &[
                "Syntax-tree and pattern rules only; no semantic analysis",
                "Vendor dialects (PL/SQL, T-SQL) parse partially; stored procedure bodies are opaque",
            ],
        }
    }

    fn has_ir(&self) -> bool {
        false
    }
}
