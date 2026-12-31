//! Folders that visitors upload from their computer. The files are written to a working directory, read
//! by the analyzer and deleted. Nothing in them is ever run.

use crate::App;
use crate::error::{ApiError, ApiResult};
use crate::jobs::{self, Checkout};
use crate::projects::Managed;
use axum::Json;
use axum::extract::{FromRequestParts, State};
use axum::http::request::Parts;
use axum::http::{StatusCode, header};
use codeforge_analyzer::{Diagnostic, DiagnosticKind};
use codeforge_storage::{Project, Source};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::Path;

/// Text grows a little when it is packed into JSON.
const MEMBER_BYTES: u64 = 48 * 1024 * 1024;
const MAX_FILES: usize = 20_000;
const MAX_DEPTH: usize = 50;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Folder {
    files: Vec<UploadedFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UploadedFile {
    /// Relative to the folder, with `/` between the parts.
    path: String,
    content: String,
}

/// A project that receives folders, after the limits for members have been checked.
pub struct Receiver(Project);

impl FromRequestParts<App> for Receiver {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &App) -> ApiResult<Receiver> {
        let Managed(project) = Managed::from_request_parts(parts, app).await?;
        if project.source != Source::Folder {
            return Err(ApiError::conflict("The code of this project does not come from a folder"));
        }
        if let Some(owner) = project.owner {
            let length = parts.headers.get(header::CONTENT_LENGTH).and_then(|l| l.to_str().ok()?.parse::<u64>().ok());
            if length.is_none_or(|l| l > MEMBER_BYTES) {
                return Err(ApiError::too_large("This folder is too large. Its source code may have up to 30 MB"));
            }
            jobs::check_storage(app).await?;
            if !app.limits.uploads.take(owner)? {
                return Err(ApiError::too_many("You have uploaded many folders. Try again in an hour"));
            }
        }
        Ok(Receiver(project))
    }
}

pub async fn analyze(
    State(app): State<App>,
    Receiver(project): Receiver,
    Json(folder): Json<Folder>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    if folder.files.is_empty() {
        return Err(ApiError::invalid("The folder contains no files that CodeForge can analyze"));
    }
    if folder.files.len() > MAX_FILES {
        return Err(ApiError::too_large(format!("A folder may have up to {MAX_FILES} source files")));
    }
    if let Some(file) = folder.files.iter().find(|f| escapes(&f.path)) {
        let shown: String = file.path.chars().take(80).flat_map(char::escape_default).collect();
        return Err(ApiError::invalid(format!(
            "Stopped: the path `{shown}` leads out of the uploaded folder. This looks like an attack on the server. \
             Nothing was stored or analyzed"
        )));
    }
    let work = app.data.join("work").join(format!("folder-{}", &crate::auth::new_token()?[..16]));
    let (checkout, skipped) = crate::blocking(move || {
        std::fs::create_dir_all(&work)?;
        let checkout = Checkout(work);
        let skipped = folder.files.into_iter().filter_map(|file| store(&checkout.0, file)).collect::<Vec<_>>();
        Ok::<_, std::io::Error>((checkout, skipped))
    })
    .await?
    .map_err(ApiError::internal)?;
    let id = jobs::start(&app, project, Some((checkout, skipped))).await?;
    Ok((StatusCode::ACCEPTED, Json(json!({ "id": id }))))
}

/// Whether a path would leave the folder. Browsers never send such paths.
fn escapes(path: &str) -> bool {
    path.starts_with(['/', '\\'])
        || path.contains('\0')
        || path.split(['/', '\\']).any(|part| part == "..")
        || (path.as_bytes().get(1) == Some(&b':') && path.starts_with(|c: char| c.is_ascii_alphabetic()))
}

/// Writes a file and returns a remark if that is not possible. Unusual names are no attack.
fn store(root: &Path, file: UploadedFile) -> Option<Diagnostic> {
    let result = place(&file.path).and_then(|()| {
        let target = root.join(&file.path);
        let write = || {
            if let Some(directory) = target.parent() {
                std::fs::create_dir_all(directory)?;
            }
            // Never replaces a file, and never follows a link.
            let mut created = std::fs::File::create_new(&target)?;
            std::io::Write::write_all(&mut created, file.content.as_bytes())
        };
        write().map_err(|_| "the server cannot store a file with this name")
    });
    let message = result.err()?.to_string();
    Some(Diagnostic { path: file.path, line: None, kind: DiagnosticKind::Skipped, message })
}

fn place(path: &str) -> Result<(), &'static str> {
    // Windows gives these names to devices, whatever their extension is.
    const DEVICES: &[&str] = &["con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "lpt1", "lpt2", "lpt3"];
    let parts: Vec<&str> = path.split('/').collect();
    let strange = |part: &&str| {
        let stem = part.split('.').next().unwrap_or("").to_ascii_lowercase();
        part.is_empty()
            || **part == *"."
            || part.len() > 200
            || part.contains(|c: char| c.is_control() || matches!(c, '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
            || (cfg!(windows) && (part.ends_with(['.', ' ']) || DEVICES.contains(&stem.as_str())))
    };
    if parts.len() > MAX_DEPTH || path.len() > 1000 {
        return Err("the path is too long");
    }
    if parts.iter().any(strange) { Err("the server cannot store a file with this name") } else { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_that_lead_out_of_the_folder_are_attacks() {
        for bad in ["../x.py", "a/../../x.py", "/etc/cron.d/x", "\\\\host\\x", "C:/x.py", "a\\..\\x.py", "a\0.py"] {
            assert!(escapes(bad), "{bad}");
        }
        for good in ["a.py", "src/..hidden/x.py", "a...b/c.py", "über/ä.py", "a b/c (1).py", "ab:y.py"] {
            assert!(!escapes(good), "{good}");
        }
    }

    #[test]
    fn unusual_names_are_skipped_and_reported() {
        assert!(["a.py", "über/ä b.py", ".gitignore", "a/b/c.d.ts"].iter().all(|p| place(p).is_ok()));
        assert!(["a//b.py", "./a.py", "a:b.py", "a\nb.py", "a/"].iter().all(|p| place(p).is_err()));
        assert!(place(&"d/".repeat(60)).is_err() && place(&"x".repeat(201)).is_err());
    }
}
