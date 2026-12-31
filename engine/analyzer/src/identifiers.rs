//! Every identifier of a file by position. The unused-code checks use the list as a second
//! opinion: a name that appears somewhere the IR does not model counts as used.

use codeforge_core::Span;
use tree_sitter::Node;

pub struct Identifiers<'a> {
    /// Sorted by offset.
    all: Vec<(u32, &'a str)>,
    strings: Vec<Span>,
}

impl<'a> Identifiers<'a> {
    pub fn collect(root: Node, source: &'a str) -> Identifiers<'a> {
        let mut out = Identifiers { all: Vec::new(), strings: Vec::new() };
        let mut cursor = root.walk();
        loop {
            let node = cursor.node();
            let kind = node.kind();
            let text = || source.get(node.byte_range()).unwrap_or("");
            if codeforge_languages::is_string_literal(kind) {
                out.strings.push(Span::new(node.start_byte(), node.end_byte()));
            }
            if kind == "preproc_arg" {
                // Macro bodies are raw text for the grammar.
                let start = node.start_byte() as u32;
                out.all.extend(words(text()).map(|(offset, word)| (start + offset as u32, word)));
            } else if node.child_count() == 0 && is_identifier(kind) {
                out.all.push((node.start_byte() as u32, text()));
            }
            if cursor.goto_first_child() {
                continue;
            }
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    return out;
                }
            }
        }
    }

    pub fn within(&self, span: Span) -> &[(u32, &'a str)] {
        let start = self.all.partition_point(|(o, _)| *o < span.start);
        let end = self.all.partition_point(|(o, _)| *o < span.end);
        &self.all[start..end.max(start)]
    }

    pub fn iter(&self) -> impl Iterator<Item = (u32, &'a str)> {
        self.all.iter().copied()
    }

    /// Whether a string literal contains `name` as a word: reflection, forward references.
    pub fn in_strings(&self, name: &str, source: &str) -> bool {
        self.strings.iter().any(|s| contains_word(s.text(source), name))
    }
}

fn is_identifier(kind: &str) -> bool {
    kind.ends_with("identifier") || matches!(kind, "name" | "constant" | "type_name")
}

fn words(text: &str) -> impl Iterator<Item = (usize, &str)> {
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    text.split(move |c| !is_word(c))
        .filter(|w| !w.is_empty())
        .map(move |w| (w.as_ptr() as usize - text.as_ptr() as usize, w))
}

pub fn contains_word(text: &str, word: &str) -> bool {
    text.contains(word) && words(text).any(|(_, w)| w == word)
}
