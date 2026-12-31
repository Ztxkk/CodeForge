//! Syntax highlighting for the source viewer, derived from the same trees as the analysis.

use crate::tokens::{is_number, is_string};
use codeforge_core::Language;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum HighlightKind {
    Comment,
    String,
    Number,
    Keyword,
    Type,
    Function,
}

/// Highlighted byte ranges in source order, without overlaps. Plain text is not listed.
pub fn highlight(language: Language, path: &str, source: &str) -> Vec<(u32, u32, HighlightKind)> {
    let tree = crate::parse(language, path, source);
    let mut out = Vec::new();
    let mut cursor = tree.walk();
    'walk: loop {
        let node = cursor.node();
        let kind = node.kind();
        // Interpolated strings are descended into so that embedded code stays readable.
        let whole_string = is_string(kind)
            && !node
                .children(&mut node.walk())
                .any(|c| c.kind().contains("interpolation") || c.kind() == "template_substitution");
        let class = if kind.ends_with("comment") {
            Some(HighlightKind::Comment)
        } else if whole_string || matches!(kind, "string_content" | "string_fragment" | "string_start" | "string_end") {
            Some(HighlightKind::String)
        } else if node.child_count() > 0 {
            None
        } else if node.is_named() {
            named_leaf(node, kind)
        } else if kind.len() > 1 && kind.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_') {
            Some(HighlightKind::Keyword)
        } else {
            None
        };
        if let Some(class) = class {
            out.push((node.start_byte() as u32, node.end_byte() as u32, class));
        }
        if class.is_none() && cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                break 'walk;
            }
        }
    }
    out
}

fn named_leaf(node: tree_sitter::Node, kind: &str) -> Option<HighlightKind> {
    if is_number(kind) {
        return Some(HighlightKind::Number);
    }
    if kind.starts_with("keyword_")
        || matches!(
            kind,
            "true"
                | "false"
                | "null"
                | "none"
                | "nil"
                | "this"
                | "self"
                | "super"
                | "boolean_literal"
                | "null_literal"
                | "modifier"
                | "visibility_modifier"
        )
    {
        return Some(HighlightKind::Keyword);
    }
    if matches!(kind, "type_identifier" | "primitive_type" | "predefined_type" | "integral_type" | "void_type") {
        return Some(HighlightKind::Type);
    }
    let parent = node.parent()?;
    let is_name = |field: &str| parent.child_by_field_name(field) == Some(node);
    let declares = (parent.kind().contains("function") || parent.kind().contains("method")) && is_name("name");
    let calls = parent.kind().contains("call") && is_name("function");
    (declares || calls || (parent.kind() == "method_invocation" && is_name("name"))).then_some(HighlightKind::Function)
}
