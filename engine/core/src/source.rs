use serde::{Deserialize, Serialize};

/// Half-open byte range into a source file. Line and column information is derived on
/// demand through [`LineIndex`] so that IR nodes stay small.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Serialize, Deserialize)]
pub struct Span {
    pub start: u32,
    pub end: u32,
}

impl Span {
    pub fn new(start: usize, end: usize) -> Self {
        Span { start: start as u32, end: end as u32 }
    }

    pub fn contains(self, other: Span) -> bool {
        self.start <= other.start && other.end <= self.end
    }

    pub fn text(self, source: &str) -> &str {
        source.get(self.start as usize..self.end as usize).unwrap_or("")
    }
}

/// Maps byte offsets to 1-based lines and 1-based columns counted in Unicode code points.
pub struct LineIndex<'a> {
    source: &'a str,
    starts: Vec<u32>,
}

impl<'a> LineIndex<'a> {
    pub fn new(source: &'a str) -> Self {
        let mut starts = vec![0];
        starts.extend(source.bytes().enumerate().filter(|(_, b)| *b == b'\n').map(|(i, _)| i as u32 + 1));
        LineIndex { source, starts }
    }

    pub fn line_count(&self) -> u32 {
        // A trailing newline terminates the last line instead of opening a new one.
        let last_is_empty = self.starts.last().is_some_and(|s| *s as usize == self.source.len());
        self.starts.len() as u32 - u32::from(last_is_empty)
    }

    pub fn line(&self, offset: u32) -> u32 {
        self.starts.partition_point(|s| *s <= offset) as u32
    }

    pub fn position(&self, offset: u32) -> (u32, u32) {
        let line = self.line(offset);
        let start = self.starts[line as usize - 1] as usize;
        let end = (offset as usize).min(self.source.len());
        let column = self.source.get(start..end).map_or(end - start, |s| s.chars().count());
        (line, column as u32 + 1)
    }

    /// Text of a 1-based line without its terminator.
    pub fn line_text(&self, line: u32) -> &'a str {
        let Some(start) = self.starts.get(line as usize - 1) else { return "" };
        let end = self.starts.get(line as usize).map_or(self.source.len(), |e| *e as usize);
        self.source[*start as usize..end].trim_end_matches(['\n', '\r'])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positions_count_code_points_not_bytes() {
        let index = LineIndex::new("aä\nßx\n");
        assert_eq!(index.line_count(), 2);
        assert_eq!(index.position(0), (1, 1));
        assert_eq!(index.position(3), (1, 3));
        // `x` follows the two-byte `ß` on line two.
        assert_eq!(index.position(6), (2, 2));
        assert_eq!(index.line_text(2), "ßx");
    }

    #[test]
    fn handles_crlf_and_missing_trailing_newline() {
        let index = LineIndex::new("a\r\nb");
        assert_eq!(index.line_count(), 2);
        assert_eq!(index.line_text(1), "a");
        assert_eq!(index.position(3), (2, 1));
        assert_eq!(LineIndex::new("").line_count(), 0);
    }
}
