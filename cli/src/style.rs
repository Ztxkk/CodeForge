//! Terminal colours. `anstream` removes them when the output is not a terminal or `NO_COLOR`
//! is set.

use codeforge_core::Severity;

fn paint(code: &str, text: &str) -> String {
    format!("\x1b[{code}m{text}\x1b[0m")
}

pub fn bold(text: &str) -> String {
    paint("1", text)
}

pub fn dim(text: &str) -> String {
    paint("2", text)
}

pub fn red(text: &str) -> String {
    paint("1;31", text)
}

pub fn green(text: &str) -> String {
    paint("1;32", text)
}

pub fn yellow(text: &str) -> String {
    paint("33", text)
}

/// Padded before colouring, because escape sequences would break the alignment.
pub fn severity(severity: Severity) -> String {
    let text = format!("{:<8}", severity.id());
    match severity {
        Severity::Critical => paint("1;31", &text),
        Severity::High => paint("31", &text),
        Severity::Medium => paint("33", &text),
        Severity::Low => paint("36", &text),
        Severity::Info => paint("2", &text),
    }
}
