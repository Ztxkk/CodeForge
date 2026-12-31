//! Patterns for dotted paths such as `java.sql.Statement.executeQuery`.

use std::collections::HashMap;

/// * `eval` matches the unqualified name only.
/// * `Statement.executeQuery` matches paths that end with these segments.
/// * `*.execute` matches any path with a receiver.
/// * `*` inside a segment matches any characters, e.g. `Files.new*`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathPattern {
    segments: Vec<String>,
    any_receiver: bool,
}

impl PathPattern {
    pub fn parse(text: &str) -> Result<PathPattern, String> {
        let normalized = codeforge_semantic::normalize_path(text.trim());
        if normalized.is_empty() || normalized.contains(char::is_whitespace) {
            return Err(format!("`{text}` is not a valid path pattern"));
        }
        let mut segments: Vec<String> = normalized.split('.').map(str::to_string).collect();
        let any_receiver = segments[0] == "*";
        if any_receiver {
            segments.remove(0);
        }
        if segments.is_empty() || segments.iter().any(String::is_empty) {
            return Err(format!("`{text}` is not a valid path pattern"));
        }
        if segments.iter().any(|s| s == "*") {
            return Err(format!("`{text}`: `*` as a whole segment is only allowed at the start"));
        }
        Ok(PathPattern { segments, any_receiver })
    }

    pub fn matches(&self, path: &str) -> bool {
        let count = path.split('.').count();
        let wanted = self.segments.len();
        if self.any_receiver {
            if count <= wanted {
                return false;
            }
        } else if wanted == 1 {
            // Unqualified names never match methods.
            return count == 1 && segment_matches(&self.segments[0], path);
        } else if count < wanted {
            return false;
        }
        path.rsplit('.').zip(self.segments.iter().rev()).all(|(p, s)| segment_matches(s, p))
    }

    fn last(&self) -> &str {
        self.segments.last().expect("validated by parse")
    }
}

fn segment_matches(pattern: &str, text: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == text,
        Some((prefix, rest)) => {
            let Some(mut text) = text.strip_prefix(prefix) else { return false };
            if rest.is_empty() {
                return true;
            }
            loop {
                if segment_matches(rest, text) {
                    return true;
                }
                match text.char_indices().nth(1) {
                    Some((i, _)) => text = &text[i..],
                    None => return text.is_empty() && rest.chars().all(|c| c == '*'),
                }
            }
        }
    }
}

/// Patterns grouped by their last segment, so that a call only meets plausible candidates.
#[derive(Debug, Clone)]
pub struct PatternIndex<T> {
    by_name: HashMap<String, Vec<(PathPattern, T)>>,
    wildcard: Vec<(PathPattern, T)>,
}

impl<T> Default for PatternIndex<T> {
    fn default() -> Self {
        PatternIndex { by_name: HashMap::new(), wildcard: Vec::new() }
    }
}

impl<T> PatternIndex<T> {
    pub fn insert(&mut self, pattern: PathPattern, value: T) {
        if pattern.last().contains('*') {
            self.wildcard.push((pattern, value));
        } else {
            self.by_name.entry(pattern.last().to_string()).or_default().push((pattern, value));
        }
    }

    /// Values whose pattern matches the path as written or its canonical form.
    pub fn find<'s>(&'s self, raw: &'s str, canonical: &'s str) -> impl Iterator<Item = &'s T> {
        let last = |path: &'s str| path.rsplit('.').next().unwrap_or(path);
        let (a, b) = (last(raw), last(canonical));
        let first = self.by_name.get(a).into_iter().flatten();
        let second = (a != b).then(|| self.by_name.get(b)).flatten().into_iter().flatten();
        first
            .chain(second)
            .chain(&self.wildcard)
            .filter(move |(pattern, _)| matches_call(pattern, raw, canonical))
            .map(|(_, v)| v)
    }
}

/// An unqualified pattern has to match the canonical form: `exec` imported from another
/// module is not the global `exec`. Classes such as `File` have to be imported, so they match as written.
pub fn matches_call(pattern: &PathPattern, raw: &str, canonical: &str) -> bool {
    let is_class = pattern.segments[0].starts_with(|c: char| c.is_ascii_uppercase());
    pattern.matches(canonical)
        || ((pattern.any_receiver || pattern.segments.len() > 1 || is_class) && pattern.matches(raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches(pattern: &str, path: &str) -> bool {
        PathPattern::parse(pattern).unwrap().matches(path)
    }

    #[test]
    fn matches_by_segment_suffix() {
        assert!(matches("Statement.executeQuery", "java.sql.Statement.executeQuery"));
        assert!(!matches("Statement.executeQuery", "PreparedStatement.executeQuery"));
        assert!(!matches("Statement.executeQuery", "executeQuery"));
        assert!(matches("std::process::Command", "std.process.Command"));
    }

    #[test]
    fn unqualified_names_do_not_match_methods() {
        assert!(matches("eval", "eval"));
        assert!(!matches("eval", "model.eval"));
    }

    #[test]
    fn wildcards() {
        assert!(matches("*.execute", "a.b().execute"));
        assert!(!matches("*.execute", "execute"));
        assert!(matches("Files.new*Reader", "java.nio.Files.newBufferedReader"));
        assert!(!matches("Files.new*Reader", "Files.newBufferedWriter"));
        assert!(matches("*.cursor().execute*", "c.cursor().executemany"));
    }

    #[test]
    fn rejects_malformed_patterns() {
        for bad in ["", "*", "a..b", "a.*.b", "a b"] {
            assert!(PathPattern::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn imported_names_hide_globals() {
        let pattern = PathPattern::parse("exec").unwrap();
        assert!(matches_call(&pattern, "exec", "exec"));
        assert!(!matches_call(&pattern, "exec", "mylib.exec"));
    }

    #[test]
    fn imported_classes_are_found() {
        let pattern = PathPattern::parse("File").unwrap();
        assert!(matches_call(&pattern, "File", "java.io.File"));
        assert!(!matches_call(&pattern, "zip.File", "zip.File"));
    }
}
