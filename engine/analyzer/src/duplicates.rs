//! Clone detection on token streams.
//!
//! Blocks of `min_tokens / 2` tokens at regular positions serve as anchors. Every clone of at
//! least `min_tokens` tokens contains one completely, so sliding a rolling hash over all files
//! and extending each verified hit finds all of them with an index that stays small.

use codeforge_languages::Token;
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};

const BASE: u64 = 0x9E37_79B9_7F4A_7C15 | 1;
/// Boilerplate that occurs more often than this is compared with its first occurrences only.
const MAX_CANDIDATES: usize = 48;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Region {
    pub file: u32,
    pub start_line: u32,
    pub end_line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Duplicate {
    pub original: Region,
    pub copy: Region,
}

pub struct Duplication {
    /// Copies without overlaps, in file order.
    pub duplicates: Vec<Duplicate>,
    /// Lines per file that also occur elsewhere, originals included.
    pub lines: Vec<u32>,
}

struct Match {
    file: u32,
    original: usize,
    start: usize,
    length: usize,
}

pub fn find(files: &[&[Token]], min_tokens: u32, min_lines: u32) -> Duplication {
    let block = (min_tokens as usize / 2).max(1);
    let mut anchors: Vec<(u64, u32, u32)> = files
        .par_iter()
        .enumerate()
        .flat_map_iter(|(file, tokens)| {
            let blocks = tokens.chunks_exact(block).enumerate();
            // Tables of constants look alike everywhere.
            let blocks = blocks.filter(|(_, b)| b.iter().map(|t| t.hash).collect::<HashSet<_>>().len() > 6);
            blocks.map(move |(i, b)| (hash(b), file as u32, (i * block) as u32))
        })
        .collect();
    anchors.par_sort_unstable();

    let power = (1..block).fold(1u64, |p, _| p.wrapping_mul(BASE));
    let matches: Vec<Vec<Match>> = files
        .par_iter()
        .enumerate()
        .map(|(file, tokens)| {
            matches_in(files, &anchors, file as u32, tokens, block, power, min_tokens as usize, min_lines)
        })
        .collect();

    let mut duplicated: Vec<Vec<(u32, u32)>> = vec![Vec::new(); files.len()];
    let mut duplicates = Vec::new();
    for (file, mut found) in matches.into_iter().enumerate() {
        let region = |file: u32, start: usize, length: usize| {
            let tokens = files[file as usize];
            Region { file, start_line: tokens[start].line, end_line: tokens[start + length - 1].line }
        };
        found.sort_by_key(|m| (std::cmp::Reverse(m.length), m.start, m.file, m.original));
        let mut taken: Vec<(usize, usize)> = Vec::new();
        for m in found {
            let (original, copy) = (region(m.file, m.original, m.length), region(file as u32, m.start, m.length));
            for r in [original, copy] {
                duplicated[r.file as usize].push((r.start_line, r.end_line));
            }
            if taken.iter().all(|(s, e)| m.start >= *e || m.start + m.length <= *s) {
                taken.push((m.start, m.start + m.length));
                duplicates.push(Duplicate { original, copy });
            }
        }
    }
    duplicates.sort_by_key(|d| (d.copy, d.original));
    Duplication { duplicates, lines: duplicated.into_iter().map(covered_lines).collect() }
}

fn hash(tokens: &[Token]) -> u64 {
    tokens.iter().fold(0, |h: u64, t| h.wrapping_mul(BASE).wrapping_add(u64::from(t.hash) + 1))
}

#[allow(clippy::too_many_arguments)]
fn matches_in(
    files: &[&[Token]],
    anchors: &[(u64, u32, u32)],
    file: u32,
    tokens: &[Token],
    block: usize,
    power: u64,
    min_tokens: usize,
    min_lines: u32,
) -> Vec<Match> {
    let mut out = Vec::new();
    if tokens.len() < min_tokens {
        return out;
    }
    // End of the last match for each alignment, so that a clone is found once.
    let mut covered: HashMap<(u32, isize), usize> = HashMap::new();
    let mut rolling = hash(&tokens[..block]);
    for at in 0..=tokens.len() - block {
        if at > 0 {
            let leaving = (u64::from(tokens[at - 1].hash) + 1).wrapping_mul(power);
            rolling = rolling
                .wrapping_sub(leaving)
                .wrapping_mul(BASE)
                .wrapping_add(u64::from(tokens[at + block - 1].hash) + 1);
        }
        let first = anchors.partition_point(|a| a.0 < rolling);
        for &(_, other, position) in anchors[first..].iter().take_while(|a| a.0 == rolling).take(MAX_CANDIDATES) {
            let position = position as usize;
            // Report the later occurrence as the copy.
            if (other, position) >= (file, at) {
                break;
            }
            let alignment = (other, at as isize - position as isize);
            if covered.get(&alignment).is_some_and(|end| at < *end) {
                continue;
            }
            let source = files[other as usize];
            let same = |a: usize, b: usize| source[a].hash == tokens[b].hash;
            if !(0..block).all(|i| same(position + i, at + i)) {
                continue;
            }
            let mut back = 0;
            while back < position && back < at && same(position - back - 1, at - back - 1) {
                back += 1;
            }
            let (original, start) = (position - back, at - back);
            // A region must not be a copy of itself.
            let limit = if other == file { start - original } else { usize::MAX };
            let mut length = back + block;
            while length < limit
                && original + length < source.len()
                && start + length < tokens.len()
                && same(original + length, start + length)
            {
                length += 1;
            }
            let length = length.min(limit);
            covered.insert(alignment, start + length);
            let lines = |t: &[Token], s: usize| t[s + length - 1].line - t[s].line + 1;
            if length >= min_tokens && lines(source, original) >= min_lines && lines(tokens, start) >= min_lines {
                out.push(Match { file: other, original, start, length });
            }
        }
    }
    out
}

fn covered_lines(mut ranges: Vec<(u32, u32)>) -> u32 {
    ranges.sort_unstable();
    let (mut total, mut last) = (0, 0);
    for (start, end) in ranges {
        let start = start.max(last + 1);
        if end >= start {
            total += end - start + 1;
            last = end;
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tokens(hashes: impl IntoIterator<Item = u32>) -> Vec<Token> {
        hashes.into_iter().enumerate().map(|(i, hash)| Token { hash, line: i as u32 / 4 + 1 }).collect()
    }

    #[test]
    fn finds_a_clone_across_files_at_any_offset() {
        let a = tokens((1000..1060).chain(0..100).chain(2000..2010));
        let b = tokens((5000..5007).chain(0..100).chain(6000..6100));
        let found = find(&[&a, &b], 40, 5);
        assert_eq!(found.duplicates.len(), 1);
        let d = &found.duplicates[0];
        assert_eq!((d.original.file, d.copy.file), (0, 1));
        assert_eq!((d.original.start_line, d.original.end_line), (16, 40));
        assert_eq!(d.copy.start_line, 2);
        assert_eq!(found.lines[0], 25);
    }

    #[test]
    fn finds_repetition_inside_one_file_without_self_overlap() {
        let a = tokens((0..50).chain(0..50).chain(0..50));
        let found = find(&[&a], 40, 5);
        assert!(!found.duplicates.is_empty());
        assert!(found.duplicates.iter().all(|d| d.original.end_line <= d.copy.start_line));
        assert!(found.lines[0] <= 38);
    }

    #[test]
    fn ignores_short_clones_and_monotonous_tables() {
        let a = tokens((0..30).chain(100..200));
        let b = tokens((0..30).chain(300..400));
        assert!(find(&[&a, &b], 40, 5).duplicates.is_empty());
        let table = tokens((0..400).map(|i| i % 3));
        assert!(find(&[&table, &table], 40, 5).duplicates.is_empty());
    }
}
