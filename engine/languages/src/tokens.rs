//! Lexical information: tokens for clone detection, comments and line classification.

use codeforge_core::{LineIndex, Span};
use tree_sitter::Node;

/// Token with literals normalised, so that clones differing only in constants still match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Token {
    pub hash: u32,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comment {
    pub span: Span,
    /// Line on which the comment ends.
    pub line: u32,
}

#[derive(Debug, Default)]
pub struct LexicalInfo {
    pub tokens: Vec<Token>,
    pub comments: Vec<Comment>,
    pub total_lines: u32,
    pub code_lines: u32,
    pub comment_lines: u32,
}

pub fn lexical_info(root: Node, source: &str, index: &LineIndex) -> LexicalInfo {
    let total_lines = index.line_count();
    let mut has_code = vec![false; total_lines as usize + 2];
    let mut has_comment = vec![false; total_lines as usize + 2];
    let mut info = LexicalInfo { total_lines, ..Default::default() };
    let mark = |lines: &mut Vec<bool>, node: Node| {
        // A node ending at column 0 does not touch its last line.
        let end = node.end_position();
        let last = if end.column == 0 && end.row > node.start_position().row { end.row } else { end.row + 1 };
        for line in node.start_position().row + 1..=last {
            if let Some(slot) = lines.get_mut(line) {
                *slot = true;
            }
        }
    };

    let mut cursor = root.walk();
    'walk: loop {
        let node = cursor.node();
        let kind = node.kind();
        let is_comment = kind.ends_with("comment");
        let is_literal = is_string(kind) || (node.child_count() == 0 && is_number(kind));
        if is_comment {
            mark(&mut has_comment, node);
            info.comments.push(Comment { span: crate::lower::span(node), line: node.end_position().row as u32 + 1 });
        } else if (is_literal || node.child_count() == 0) && node.end_byte() > node.start_byte() {
            // Text outside of `<?php ... ?>` is markup, not code to compare.
            if kind != "text" {
                mark(&mut has_code, node);
                let text = if is_literal { "<literal>" } else { &source[node.byte_range()] };
                if !matches!(text, ";" | ",") {
                    info.tokens.push(Token { hash: hash(text), line: node.start_position().row as u32 + 1 });
                }
            }
        }
        if !is_comment && !is_literal && cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                break 'walk;
            }
        }
    }
    info.code_lines = has_code.iter().filter(|c| **c).count() as u32;
    info.comment_lines =
        has_comment.iter().zip(&has_code).filter(|(comment, code)| **comment && !**code).count() as u32;
    info
}

pub fn is_string(kind: &str) -> bool {
    matches!(
        kind,
        "string"
            | "string_literal"
            | "interpreted_string_literal"
            | "raw_string_literal"
            | "verbatim_string_literal"
            | "char_literal"
            | "character_literal"
            | "rune_literal"
            | "encapsed_string"
            | "text_block"
            | "nowdoc"
            | "heredoc"
            | "multiline_string_literal"
            | "template_string"
            | "interpolated_string_expression"
            | "system_lib_string"
    )
}

pub(crate) fn is_number(kind: &str) -> bool {
    kind == "number"
        || kind == "integer"
        || kind == "float"
        || (kind.ends_with("_literal") && !is_string(kind) && kind != "boolean_literal" && kind != "null_literal")
}

/// FNV-1a. Stable across platforms and releases, which the result cache relies on.
fn hash(text: &str) -> u32 {
    text.bytes().fold(0x811c_9dc5, |h, b| (h ^ u32::from(b)).wrapping_mul(0x0100_0193))
}
