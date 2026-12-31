//! Results of unchanged files from earlier runs.
//!
//! One file holds the results of all source files. An entry is valid only for the exact
//! content, path, rules, thresholds and engine build it was made with, so a stale entry is
//! never used. A damaged cache is ignored and rebuilt.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};

const MAGIC: &str = "codeforge-cache-1";

pub type Key = [u8; 32];
type Stored = Vec<(String, Key, Vec<u8>)>;

pub struct Cache {
    path: PathBuf,
    entries: HashMap<String, (Key, Vec<u8>)>,
}

impl Cache {
    /// The second value tells why existing data could not be used.
    pub fn open(directory: &Path) -> (Cache, Option<String>) {
        let path = directory.join("cache.bin");
        let mut cache = Cache { path, entries: HashMap::new() };
        let bytes = match std::fs::read(&cache.path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return (cache, None),
            Err(e) => return (cache, Some(format!("cannot read the result cache: {e}"))),
        };
        match postcard::from_bytes::<(String, Stored)>(&bytes) {
            Ok((magic, stored)) if magic == MAGIC => {
                cache.entries = stored.into_iter().map(|(path, key, data)| (path, (key, data))).collect();
                (cache, None)
            }
            _ => (cache, Some("the result cache is damaged or from another release and was rebuilt".into())),
        }
    }

    pub fn get(&self, path: &str, key: &Key) -> Option<&[u8]> {
        self.entries.get(path).filter(|(k, _)| k == key).map(|(_, data)| data.as_slice())
    }

    /// Replaces the results of the given files. Entries of files that were not part of this run
    /// stay as long as `exists` holds, so that a partial scan does not discard the others.
    pub fn save(mut self, results: Vec<(String, Key, Vec<u8>)>, exists: impl Fn(&str) -> bool) -> io::Result<()> {
        for (path, key, data) in results {
            self.entries.insert(path, (key, data));
        }
        let mut stored: Stored =
            self.entries.into_iter().filter(|(p, _)| exists(p)).map(|(p, (k, d))| (p, k, d)).collect();
        stored.sort_by(|a, b| a.0.cmp(&b.0));
        let bytes = postcard::to_stdvec(&(MAGIC, stored)).map_err(io::Error::other)?;
        let directory = self.path.parent().unwrap_or(Path::new("."));
        std::fs::create_dir_all(directory)?;
        let ignore = directory.join(".gitignore");
        if !ignore.exists() {
            std::fs::write(ignore, "*\n")?;
        }
        // Readers never see a half-written file.
        let temporary = self.path.with_extension(format!("tmp{}", std::process::id()));
        std::fs::write(&temporary, bytes)?;
        std::fs::rename(&temporary, &self.path).inspect_err(|_| {
            let _ = std::fs::remove_file(&temporary);
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn returns_only_exact_matches_and_survives_damage() {
        let dir = std::env::temp_dir().join(format!("codeforge-cache-test-{}", std::process::id()));
        let (cache, note) = Cache::open(&dir);
        assert!(note.is_none());
        cache.save(vec![("a".into(), [1; 32], vec![7]), ("gone".into(), [1; 32], vec![8])], |p| p != "gone").unwrap();
        let (cache, _) = Cache::open(&dir);
        assert_eq!(cache.get("a", &[1; 32]), Some(&[7u8][..]));
        assert_eq!(cache.get("a", &[2; 32]), None);
        assert_eq!(cache.get("gone", &[1; 32]), None);
        std::fs::write(dir.join("cache.bin"), b"garbage").unwrap();
        let (cache, note) = Cache::open(&dir);
        assert!(note.is_some() && cache.get("a", &[1; 32]).is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
