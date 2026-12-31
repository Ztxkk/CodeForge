use crate::Language;
use serde::{Deserialize, Serialize};

macro_rules! text_enum {
    ($(#[$meta:meta])* $name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(rename_all = "kebab-case")]
        pub enum $name { $($variant),+ }

        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant),+];

            pub fn id(self) -> &'static str {
                match self { $($name::$variant => $text),+ }
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.id())
            }
        }

        impl std::str::FromStr for $name {
            type Err = String;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                $name::ALL.iter().copied().find(|v| v.id() == s.to_ascii_lowercase()).ok_or_else(|| {
                    let known: Vec<_> = $name::ALL.iter().map(|v| v.id()).collect();
                    format!("unknown {} `{s}` (expected one of: {})",
                        stringify!($name).to_ascii_lowercase(), known.join(", "))
                })
            }
        }
    };
}

text_enum!(
    /// Ordered from least to most severe so that `severity >= threshold` reads naturally.
    Severity { Info => "info", Low => "low", Medium => "medium", High => "high", Critical => "critical" }
);

text_enum!(
    /// How certain the engine is that the reported pattern is really present.
    Confidence { Low => "low", Medium => "medium", High => "high" }
);

text_enum!(
    /// Separates what the engine has established from what it merely suspects.
    Assessment {
        // The evidence in the finding is sufficient on its own.
        Confirmed => "confirmed",
        // A risky pattern whose impact depends on context the engine cannot see.
        Potential => "potential",
    }
);

text_enum!(
    /// The software quality a finding affects. Every category belongs to exactly one domain.
    Domain { Security => "security", Reliability => "reliability", Maintainability => "maintainability" }
);

text_enum!(
    Category {
        Injection => "injection",
        CrossSiteScripting => "cross-site-scripting",
        Deserialization => "deserialization",
        Cryptography => "cryptography",
        Secrets => "secrets",
        DangerousApi => "dangerous-api",
        Configuration => "configuration",
        Dependency => "dependency",
        InputValidation => "input-validation",
        Authentication => "authentication",
        Authorization => "authorization",
        Correctness => "correctness",
        ResourceManagement => "resource-management",
        ErrorHandling => "error-handling",
        UnusedCode => "unused-code",
        DeadCode => "dead-code",
        Complexity => "complexity",
        Duplication => "duplication",
        Architecture => "architecture",
        Style => "style",
    }
);

impl Category {
    pub fn domain(self) -> Domain {
        use Category::*;
        match self {
            Injection | CrossSiteScripting | Deserialization | Cryptography | Secrets | DangerousApi
            | Configuration | Dependency | InputValidation | Authentication | Authorization => Domain::Security,
            Correctness | ResourceManagement | ErrorHandling => Domain::Reliability,
            UnusedCode | DeadCode | Complexity | Duplication | Architecture | Style => Domain::Maintainability,
        }
    }
}

/// A region in a project file. Lines and columns are 1-based; columns count Unicode
/// code points and `end_column` is exclusive.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Location {
    /// Project-relative path with `/` separators on every platform.
    pub path: String,
    pub start_line: u32,
    pub start_column: u32,
    pub end_line: u32,
    pub end_column: u32,
}

/// One step of the reasoning behind a finding, e.g. a hop on a taint path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub location: Location,
    pub message: String,
    /// Source line at `location`, trimmed. Secrets are redacted before they get here.
    pub code: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snippet {
    pub start_line: u32,
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Suppression {
    /// `inline` for source comments, `config` for entries in `codeforge.toml`.
    pub kind: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub title: String,
    pub message: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub assessment: Assessment,
    pub category: Category,
    pub domain: Domain,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<Language>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe: Option<String>,
    pub location: Location,
    pub snippet: Snippet,
    pub evidence: Vec<Evidence>,
    pub remediation: String,
    /// Estimated minutes to resolve, taken from the rule definition.
    pub effort_minutes: u32,
    /// Identity that survives unrelated edits; used for baselines and history.
    pub fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppression: Option<Suppression>,
}

impl Finding {
    pub fn is_open(&self) -> bool {
        self.suppression.is_none()
    }

    /// Deterministic report order: by position first, then by rule.
    pub fn sort_key(&self) -> (&Location, &str, &str) {
        (&self.location, &self.rule_id, &self.message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severities_are_ordered_for_threshold_checks() {
        assert!(Severity::Critical > Severity::High && Severity::Low > Severity::Info);
        assert_eq!("HIGH".parse::<Severity>().unwrap(), Severity::High);
        assert!("urgent".parse::<Severity>().unwrap_err().contains("expected one of"));
    }

    #[test]
    fn ids_match_serde_names() {
        for c in Category::ALL {
            assert_eq!(serde_json::to_string(c).unwrap(), format!("\"{}\"", c.id()));
        }
    }
}
