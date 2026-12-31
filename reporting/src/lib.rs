//! Report formats. Every format renders the same [`Report`]; to add one, implement a
//! `render` function and list it in [`Format`].

mod csv;
mod html;
mod markdown;
mod sarif;

use codeforge_analyzer::Report;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Complete report, also used for baselines and uploads.
    Json,
    /// SARIF 2.1.0 for code scanning services.
    Sarif,
    /// One row per finding.
    Csv,
    Markdown,
    /// Self-contained page for people.
    Html,
}

impl Format {
    pub const ALL: &[Format] = &[Format::Json, Format::Sarif, Format::Csv, Format::Markdown, Format::Html];

    pub fn id(self) -> &'static str {
        match self {
            Format::Json => "json",
            Format::Sarif => "sarif",
            Format::Csv => "csv",
            Format::Markdown => "markdown",
            Format::Html => "html",
        }
    }

    /// Recognises a format by the extension of an output file.
    pub fn from_file_name(name: &str) -> Option<Format> {
        match name.rsplit_once('.')?.1.to_ascii_lowercase().as_str() {
            "json" => Some(Format::Json),
            "sarif" => Some(Format::Sarif),
            "csv" => Some(Format::Csv),
            "md" => Some(Format::Markdown),
            "html" | "htm" => Some(Format::Html),
            _ => None,
        }
    }

    pub fn media_type(self) -> &'static str {
        match self {
            Format::Json => "application/json",
            Format::Sarif => "application/sarif+json",
            Format::Csv => "text/csv; charset=utf-8",
            Format::Markdown => "text/markdown; charset=utf-8",
            Format::Html => "text/html; charset=utf-8",
        }
    }
}

impl std::str::FromStr for Format {
    type Err = String;

    fn from_str(text: &str) -> Result<Format, String> {
        Format::ALL.iter().copied().find(|f| f.id() == text).ok_or_else(|| {
            let known: Vec<&str> = Format::ALL.iter().map(|f| f.id()).collect();
            format!("unknown format `{text}` (expected one of: {})", known.join(", "))
        })
    }
}

pub fn render(report: &Report, format: Format) -> String {
    match format {
        Format::Json => serde_json::to_string_pretty(report).expect("reports contain only serializable data") + "\n",
        Format::Sarif => sarif::render(report),
        Format::Csv => csv::render(report),
        Format::Markdown => markdown::render(report),
        Format::Html => html::render(report),
    }
}

/// `125` becomes `2h 5min`, a working day has eight hours.
pub fn effort(minutes: u32) -> String {
    let (days, hours, rest) = (minutes / 480, minutes % 480 / 60, minutes % 60);
    let parts = [(days, "d"), (hours, "h"), (rest, "min")];
    let parts: Vec<String> =
        parts.iter().filter(|(n, _)| *n > 0).take(2).map(|(n, unit)| format!("{n}{unit}")).collect();
    if parts.is_empty() { "0min".into() } else { parts.join(" ") }
}

#[cfg(test)]
mod tests;
