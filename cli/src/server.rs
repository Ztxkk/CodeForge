//! Hosting CodeForge for others, and sending reports there.

use crate::local::wait;
use crate::rules::count;
use crate::{Failure, Outcome, style};
use anstream::{eprintln, println};
use clap::{Args, Subcommand};
use codeforge_analyzer::Report;
use codeforge_api::storage::{Database, Role};
use codeforge_api::{Access, ServeError, Settings, check_user_name, hash_password, random_password, serve};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Duration;
use tokio::net::TcpListener;

#[derive(Args)]
pub struct DatabaseArgs {
    /// PostgreSQL address, e.g. postgres://user@host/codeforge [default: a file in the data directory]
    #[arg(long, env = "CODEFORGE_DATABASE", hide_env_values = true, value_name = "URL")]
    database: Option<String>,
    /// Directory for working copies, caches and the default database
    #[arg(long, env = "CODEFORGE_DATA", default_value = "codeforge-data", value_name = "DIRECTORY")]
    data: PathBuf,
}

#[derive(Args)]
pub struct ServeArgs {
    /// Address and port to listen on
    #[arg(long, env = "CODEFORGE_LISTEN", default_value = "127.0.0.1:8080", value_name = "ADDRESS")]
    listen: String,
    #[command(flatten)]
    database: DatabaseArgs,
    /// Browsers reach the server without https. Passwords can then be read on the way
    #[arg(long, env = "CODEFORGE_INSECURE_HTTP")]
    insecure_http: bool,
    /// Take the address of clients from X-Forwarded-For. Only behind a proxy that sets it
    #[arg(long, env = "CODEFORGE_BEHIND_PROXY")]
    behind_proxy: bool,
    /// Threads per analysis [default: all cores]
    #[arg(long, env = "CODEFORGE_THREADS", default_value_t = 0, hide_default_value = true, value_name = "N")]
    threads: usize,
    /// Let everybody create an account. Needs --operator and --contact
    #[arg(long, env = "CODEFORGE_REGISTRATION")]
    registration: bool,
    /// Who runs this server. The privacy policy and the terms name the operator
    #[arg(long, env = "CODEFORGE_OPERATOR", default_value = "", hide_default_value = true, value_name = "NAME")]
    operator: String,
    /// Email or web address where users reach the operator
    #[arg(long, env = "CODEFORGE_CONTACT", default_value = "", hide_default_value = true, value_name = "ADDRESS")]
    contact: String,
    /// Size of the database from which on members cannot add results
    #[arg(long, env = "CODEFORGE_STORAGE_LIMIT_MB", default_value_t = 3000, value_name = "MB")]
    storage_limit_mb: u64,
}

#[derive(Subcommand)]
pub enum UserCommand {
    /// Add a user with a random password, or the one in CODEFORGE_PASSWORD
    Add {
        name: String,
        /// `admin` may change everything, `viewer` sees all projects, `member` has own projects
        #[arg(long, default_value = "viewer")]
        role: Role,
        #[command(flatten)]
        database: DatabaseArgs,
    },
    /// Give a user a new password
    ResetPassword {
        name: String,
        #[command(flatten)]
        database: DatabaseArgs,
    },
    /// List all users
    List {
        #[command(flatten)]
        database: DatabaseArgs,
    },
    /// Delete a user
    Remove {
        name: String,
        #[command(flatten)]
        database: DatabaseArgs,
    },
}

impl DatabaseArgs {
    async fn open(&self) -> Result<Database, Failure> {
        if let Some(url) = &self.database {
            return Ok(Database::connect(url).await?);
        }
        std::fs::create_dir_all(&self.data)
            .map_err(|e| Failure::runtime(format!("cannot create {}: {e}", self.data.display())))?;
        Ok(Database::open_file(&self.data.join("codeforge.db")).await?)
    }
}

pub async fn listen(address: &str) -> Result<TcpListener, Failure> {
    TcpListener::bind(address).await.map_err(|e| Failure::runtime(format!("cannot listen on {address}: {e}")))
}

pub fn run(args: ServeArgs) -> Outcome {
    wait(async {
        let database = args.database.open().await?;
        let listener = listen(&args.listen).await?;
        eprintln!("CodeForge {} listens on http://{}", env!("CARGO_PKG_VERSION"), args.listen);
        let settings = Settings {
            access: Access::Accounts,
            data: args.database.data.clone(),
            behind_proxy: args.behind_proxy,
            secure: !args.insecure_http,
            threads: args.threads,
            registration: args.registration,
            operator: args.operator,
            contact: args.contact,
            storage_limit_mb: args.storage_limit_mb,
        };
        serve(listener, database, settings).await.map_err(|e| match e {
            ServeError::NoUser | ServeError::NoOperator => Failure::usage(e),
            _ => Failure::runtime(e),
        })
    })?;
    Ok(ExitCode::SUCCESS)
}

pub fn user(command: UserCommand) -> Outcome {
    let missing = |name: &str| Failure::usage(format!("there is no user `{name}`"));
    wait(async {
        match command {
            UserCommand::Add { name, role, database } => {
                check_user_name(&name).map_err(Failure::usage)?;
                let (hash, chosen) = password()?;
                database.open().await?.add_user(&name, &hash, role).await?;
                println!("Added {name} as {}", role.id());
                show_password(chosen);
            }
            UserCommand::ResetPassword { name, database } => {
                let database = database.open().await?;
                let (user, _) = database.user(&name).await?.ok_or_else(|| missing(&name))?;
                let (hash, chosen) = password()?;
                database.set_password(user.id, &hash).await?;
                println!("Changed the password of {name} and ended all sessions");
                show_password(chosen);
            }
            UserCommand::List { database } => {
                let users = database.open().await?.users().await?;
                users.iter().for_each(|u| println!("{:<30} {}", u.name, u.role.id()));
                println!("{}", count(users.len(), "user"));
            }
            UserCommand::Remove { name, database } => {
                let database = database.open().await?;
                let (user, _) = database.user(&name).await?.ok_or_else(|| missing(&name))?;
                if !database.delete_user(user.id).await? {
                    return Err(Failure::usage("the last administrator cannot be removed"));
                }
                println!("Removed {name}");
            }
        }
        Ok(ExitCode::SUCCESS)
    })
}

/// Hash of the new password, and the password itself when it was generated here.
fn password() -> Result<(String, Option<String>), Failure> {
    match std::env::var("CODEFORGE_PASSWORD") {
        Ok(password) => Ok((hash_password(&password).map_err(Failure::usage)?, None)),
        Err(_) => {
            let password = random_password().map_err(Failure::runtime)?;
            Ok((hash_password(&password).map_err(Failure::runtime)?, Some(password)))
        }
    }
}

fn show_password(generated: Option<String>) {
    if let Some(password) = generated {
        println!("Password: {}\nIt is not shown again. Change it after signing in.", style::bold(&password));
    }
}

#[derive(Args)]
pub struct UploadArgs {
    /// Send the report to this CodeForge server; needs --project and a token in CODEFORGE_TOKEN
    #[arg(long, value_name = "URL", requires = "project")]
    pub upload: Option<String>,
    /// Short name of the project on the server
    #[arg(long, value_name = "NAME", requires = "upload")]
    project: Option<String>,
    /// Commit of the code [default: from the build environment or git]
    #[arg(long, value_name = "COMMIT", requires = "upload")]
    revision: Option<String>,
    /// Send the source code too, so that the dashboard can show it. Detected secrets are blanked out
    #[arg(long, requires = "upload")]
    pub with_source: bool,
}

impl UploadArgs {
    /// Checks the arguments before the analysis takes time.
    pub fn target(&self, root: &Path) -> Result<Option<Upload>, Failure> {
        let (Some(server), Some(project)) = (&self.upload, &self.project) else { return Ok(None) };
        let server = server.trim_end_matches('/');
        let host = server.split_once("://").map_or("", |(_, rest)| rest);
        let host = host.rsplit_once(':').map_or(host, |(host, _)| host);
        if !server.starts_with("https://")
            && !(server.starts_with("http://") && matches!(host, "localhost" | "127.0.0.1"))
        {
            return Err(Failure::usage("--upload needs an address that starts with https://"));
        }
        if project.is_empty() || !project.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(Failure::usage(format!("`{project}` is not the short name of a project")));
        }
        let token = std::env::var("CODEFORGE_TOKEN")
            .map_err(|_| Failure::usage("--upload needs a token of the project in the variable CODEFORGE_TOKEN"))?;
        let revision = self.revision.clone().or_else(|| detect_revision(root));
        Ok(Some(Upload { server: server.to_string(), project: project.clone(), token, revision }))
    }
}

fn detect_revision(root: &Path) -> Option<String> {
    let from_build = ["GITHUB_SHA", "CI_COMMIT_SHA"].iter().find_map(|name| std::env::var(name).ok());
    from_build.or_else(|| {
        let output = Command::new("git").arg("-C").arg(root).args(["rev-parse", "HEAD"]).output().ok()?;
        let text = String::from_utf8(output.stdout).ok()?.trim().to_string();
        (output.status.success() && !text.is_empty()).then_some(text)
    })
}

pub struct Upload {
    server: String,
    project: String,
    token: String,
    revision: Option<String>,
}

impl Upload {
    /// Sends the report and returns whether the quality gate passes with the reviews on the server.
    pub fn send(&self, report: &Report) -> Result<bool, Failure> {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(300)))
            .build()
            .into();
        let address = format!("{}/api/v1/projects/{}/reports", self.server, self.project);
        let mut request = agent.post(&address).header("Authorization", format!("Bearer {}", self.token));
        if let Some(revision) = &self.revision {
            request = request.query("revision", revision);
        }
        let failed = |e: ureq::Error| Failure::runtime(format!("the report could not be sent to {}: {e}", self.server));
        let mut response = request.send_json(report).map_err(failed)?;
        let status = response.status();
        let answer: serde_json::Value = response.body_mut().read_json().unwrap_or_default();
        if !status.is_success() {
            let message = answer["error"]["message"].as_str().unwrap_or("no explanation");
            return Err(Failure::runtime(format!("the server refused the report ({status}): {message}")));
        }
        println!("Report sent to {}/projects/{}", self.server, self.project);
        Ok(answer["gate_passed"].as_bool().unwrap_or(report.gate.passed))
    }
}
