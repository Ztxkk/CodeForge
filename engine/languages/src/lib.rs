//! Language integrations. Each [`Frontend`] couples a tree-sitter grammar with the rules
//! that lower its syntax tree to the CodeForge IR.
//!
//! Constructs shared by many languages are lowered once in [`lower`]; a frontend only
//! implements what differs, mostly declarations and imports.

use codeforge_core::{Language, Span};
use codeforge_ir::Module;
use serde::Serialize;
use tree_sitter::{Node, Parser, Tree};

mod highlight;
pub mod lower;
mod tokens;

mod c_family;
mod csharp;
mod ecmascript;
mod go;
mod java;
mod kotlin;
mod lua;
mod php;
mod python;
mod rust;
mod sql;

pub use highlight::{HighlightKind, highlight};
pub use tokens::{Comment, LexicalInfo, Token, is_string as is_string_literal, lexical_info};

/// Level of support for one analysis in one language.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Support {
    Full,
    /// Works with documented limitations.
    Partial,
    None,
}

/// What an integration really delivers. Shown by `codeforge languages` and in the docs.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Capabilities {
    pub syntax: Support,
    pub symbols: Support,
    pub control_flow: Support,
    pub data_flow: Support,
    /// Resolution of calls into other files.
    pub cross_file: Support,
    pub types: Support,
    pub limitations: &'static [&'static str],
}

/// A language integration.
pub trait Frontend: Sync {
    fn language(&self) -> Language;

    /// `path` allows dialects, e.g. TSX.
    fn grammar(&self, path: &str) -> tree_sitter::Language;

    fn capabilities(&self) -> Capabilities;

    /// Lowers a statement or declaration that needs language-specific treatment.
    /// Returns `false` to fall back to the shared lowering.
    fn statement(&self, _lw: &mut lower::Lowerer, _node: Node, _out: &mut Vec<codeforge_ir::Stmt>) -> bool {
        false
    }

    /// Lowers an expression that needs language-specific treatment.
    fn expression(&self, _lw: &mut lower::Lowerer, _node: Node) -> Option<codeforge_ir::Expr> {
        None
    }

    /// Whether the language has an IR at all. SQL is analysed on the syntax tree only.
    fn has_ir(&self) -> bool {
        true
    }
}

pub fn frontend(language: Language) -> &'static dyn Frontend {
    match language {
        Language::Java => &java::Java,
        Language::Kotlin => &kotlin::Kotlin,
        Language::Python => &python::Python,
        Language::JavaScript => &ecmascript::JavaScript,
        Language::TypeScript => &ecmascript::TypeScript,
        Language::C => &c_family::C,
        Language::Cpp => &c_family::Cpp,
        Language::CSharp => &csharp::CSharp,
        Language::Go => &go::Go,
        Language::Rust => &rust::Rust,
        Language::Php => &php::Php,
        Language::Lua => &lua::Lua,
        Language::Sql => &sql::Sql,
    }
}

/// Parses `source`. Tree-sitter recovers from syntax errors, so a tree is always returned;
/// the damaged regions are listed in [`Module::syntax_errors`].
pub fn parse(language: Language, path: &str, source: &str) -> Tree {
    let mut parser = Parser::new();
    parser
        .set_language(&frontend(language).grammar(path))
        .expect("bundled grammars match the linked tree-sitter version");
    parser.parse(source, None).expect("parsing only fails without a language or on cancellation")
}

/// Lowers a parsed file to the IR.
pub fn lower(language: Language, tree: &Tree, source: &str) -> Module {
    lower::Lowerer::new(frontend(language), source).run(tree.root_node())
}

/// Top-most error regions of the tree. Missing tokens count as errors.
pub fn syntax_errors(root: Node) -> Vec<Span> {
    let mut errors = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.is_error() || node.is_missing() {
            errors.push(Span::new(node.start_byte(), node.end_byte()));
        } else if node.has_error() {
            let mut cursor = node.walk();
            stack.extend(node.children(&mut cursor));
        }
    }
    errors.sort();
    errors
}

#[cfg(test)]
mod tests;
