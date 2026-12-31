use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    Java,
    Kotlin,
    Python,
    JavaScript,
    TypeScript,
    C,
    Cpp,
    CSharp,
    Go,
    Rust,
    Php,
    Lua,
    Sql,
}

impl Language {
    pub const ALL: [Language; 13] = [
        Language::Java,
        Language::Kotlin,
        Language::Python,
        Language::JavaScript,
        Language::TypeScript,
        Language::C,
        Language::Cpp,
        Language::CSharp,
        Language::Go,
        Language::Rust,
        Language::Php,
        Language::Lua,
        Language::Sql,
    ];

    /// Stable machine-readable identifier used in configuration, rules and reports.
    pub fn id(self) -> &'static str {
        match self {
            Language::Java => "java",
            Language::Kotlin => "kotlin",
            Language::Python => "python",
            Language::JavaScript => "javascript",
            Language::TypeScript => "typescript",
            Language::C => "c",
            Language::Cpp => "cpp",
            Language::CSharp => "csharp",
            Language::Go => "go",
            Language::Rust => "rust",
            Language::Php => "php",
            Language::Lua => "lua",
            Language::Sql => "sql",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Language::Java => "Java",
            Language::Kotlin => "Kotlin",
            Language::Python => "Python",
            Language::JavaScript => "JavaScript",
            Language::TypeScript => "TypeScript",
            Language::C => "C",
            Language::Cpp => "C++",
            Language::CSharp => "C#",
            Language::Go => "Go",
            Language::Rust => "Rust",
            Language::Php => "PHP",
            Language::Lua => "Lua",
            Language::Sql => "SQL",
        }
    }

    /// Detects the language from the file extension.
    ///
    /// `.h` maps to C here; project discovery promotes it to C++ when the project
    /// contains C++ translation units.
    pub fn from_path(path: &Path) -> Option<Language> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        Some(match ext.as_str() {
            "java" => Language::Java,
            "kt" | "kts" => Language::Kotlin,
            "py" | "pyi" | "pyw" => Language::Python,
            "js" | "jsx" | "mjs" | "cjs" => Language::JavaScript,
            "ts" | "tsx" | "mts" | "cts" => Language::TypeScript,
            "c" | "h" => Language::C,
            "cc" | "cpp" | "cxx" | "c++" | "hpp" | "hh" | "hxx" | "ipp" | "inl" => Language::Cpp,
            "cs" => Language::CSharp,
            "go" => Language::Go,
            "rs" => Language::Rust,
            "php" | "phtml" => Language::Php,
            "lua" => Language::Lua,
            "sql" => Language::Sql,
            _ => return None,
        })
    }
}

impl std::fmt::Display for Language {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.id())
    }
}

impl std::str::FromStr for Language {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let wanted = match s.to_ascii_lowercase().as_str() {
            "js" => "javascript".to_string(),
            "ts" => "typescript".to_string(),
            "py" => "python".to_string(),
            "c++" => "cpp".to_string(),
            "c#" | "cs" => "csharp".to_string(),
            "golang" => "go".to_string(),
            "kt" => "kotlin".to_string(),
            "rs" => "rust".to_string(),
            other => other.to_string(),
        };
        Language::ALL.into_iter().find(|l| l.id() == wanted).ok_or_else(|| {
            let known: Vec<_> = Language::ALL.iter().map(|l| l.id()).collect();
            format!("unknown language `{s}` (supported: {})", known.join(", "))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_round_trip_through_parsing_and_serde() {
        for lang in Language::ALL {
            assert_eq!(lang.id().parse::<Language>().unwrap(), lang);
            assert_eq!(serde_json::to_string(&lang).unwrap(), format!("\"{}\"", lang.id()));
        }
        assert!("cobol".parse::<Language>().is_err());
    }

    #[test]
    fn detects_by_extension_case_insensitively() {
        assert_eq!(Language::from_path(Path::new("a/B.JAVA")), Some(Language::Java));
        assert_eq!(Language::from_path(Path::new("x.tsx")), Some(Language::TypeScript));
        assert_eq!(Language::from_path(Path::new("Makefile")), None);
    }
}
