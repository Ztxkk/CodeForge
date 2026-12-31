//! Turns byte ranges into locations and code excerpts, without the secrets they contain.

use codeforge_core::{LineIndex, Location, Snippet, Span};

const CONTEXT_LINES: u32 = 2;
const MAX_SNIPPET_LINES: u32 = 12;
const MAX_LINE_CHARS: usize = 240;

#[derive(Debug, Clone)]
pub struct Place {
    pub location: Location,
    /// First line, trimmed.
    pub code: String,
    pub snippet: Snippet,
}

pub struct Locator<'a> {
    path: &'a str,
    source: &'a str,
    index: LineIndex<'a>,
    secrets: &'a [Span],
    /// The same secret may appear in other places of the file.
    secret_texts: Vec<&'a str>,
}

impl<'a> Locator<'a> {
    pub fn new(path: &'a str, source: &'a str, secrets: &'a [Span]) -> Self {
        let texts = secrets.iter().map(|s| s.text(source).trim_matches(['"', '\'', '`']));
        let mut secret_texts: Vec<&str> = texts.filter(|t| t.len() >= 6 && !t.contains('\n')).collect();
        secret_texts.sort_unstable();
        secret_texts.dedup();
        Locator { path, source, index: LineIndex::new(source), secrets, secret_texts }
    }

    pub fn place(&self, span: Span) -> Place {
        let (start_line, start_column) = self.index.position(span.start);
        // An end at the start of a line belongs to the line before.
        let end = if span.end > span.start && self.source.as_bytes().get(span.end as usize - 1) == Some(&b'\n') {
            span.end - 1
        } else {
            span.end
        };
        let (end_line, end_column) = self.index.position(end.max(span.start));
        let first = start_line.saturating_sub(CONTEXT_LINES).max(1);
        let last = (end_line + CONTEXT_LINES).min(self.index.line_count().max(1)).min(first + MAX_SNIPPET_LINES - 1);
        Place {
            location: Location { path: self.path.to_string(), start_line, start_column, end_line, end_column },
            code: self.line(start_line).trim().to_string(),
            snippet: Snippet { start_line: first, lines: (first..=last).map(|l| self.line(l)).collect() },
        }
    }

    /// Text of a line with secrets replaced and overlong content cut.
    fn line(&self, line: u32) -> String {
        let text = self.index.line_text(line);
        if text.is_empty() {
            return String::new();
        }
        let start = (text.as_ptr() as usize).saturating_sub(self.source.as_ptr() as usize) as u32;
        let end = start + text.len() as u32;
        let mut out = String::new();
        let mut from = start;
        let mut hidden: Vec<Span> = self.secrets.iter().copied().filter(|s| s.start < end && s.end > start).collect();
        hidden.sort_unstable();
        for secret in hidden {
            let (cut, resume) = (secret.start.max(from), secret.end.min(end));
            if resume <= cut {
                continue;
            }
            out.push_str(&self.source[from as usize..cut as usize]);
            out.push_str("********");
            from = resume;
        }
        out.push_str(&self.source[from as usize..end as usize]);
        for secret in &self.secret_texts {
            out = out.replace(secret, "********");
        }
        match out.char_indices().nth(MAX_LINE_CHARS) {
            Some((cut, _)) => format!("{}...", &out[..cut]),
            None => out,
        }
    }
}

/// The whole text with secrets replaced. Line breaks inside secrets stay, so that every line
/// keeps its number.
pub fn blank(source: &str, secrets: &[Span]) -> String {
    let mut spans = secrets.to_vec();
    spans.sort_unstable();
    let mut out = String::with_capacity(source.len());
    let mut from = 0;
    for secret in spans {
        let (start, end) = (secret.start.max(from) as usize, secret.end as usize);
        if end <= start {
            continue;
        }
        out.push_str(&source[from as usize..start]);
        out.push_str("********");
        out.extend(source[start..end].chars().filter(|c| *c == '\n'));
        from = secret.end;
    }
    out.push_str(&source[from as usize..]);
    for secret in Locator::new("", source, secrets).secret_texts {
        out = out.replace(secret, "********");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hides_secrets_everywhere_and_limits_length() {
        let source = "a = 1\npw = 'S3cretValue'\nother('S3cretValue')\nk = '''BEGIN\nAAAA\nEND'''\n";
        let at = |text: &str| source.find(text).unwrap();
        let secrets = [Span::new(at("'S3c"), at("'S3c") + 13), Span::new(at("'''B"), source.len() - 1)];
        let place = Locator::new("x.py", source, &secrets).place(Span::new(at("pw"), at("other") - 1));
        assert_eq!(place.code, "pw = ********");
        assert_eq!(place.snippet.start_line, 1);
        assert_eq!(place.snippet.lines, ["a = 1", "pw = ********", "other('********')", "k = ********"]);
        assert_eq!((place.location.start_line, place.location.end_line), (2, 2));
        assert_eq!(blank(source, &secrets), "a = 1\npw = ********\nother('********')\nk = ********\n\n\n");
        let long = format!("x = \"{}\"", "ä".repeat(500));
        let place = Locator::new("x", &long, &[]).place(Span::new(0, 5));
        assert_eq!(place.code.chars().count(), MAX_LINE_CHARS + 3);
    }
}
