//! Fetches public repositories without giving them, or whoever names them, power over the server.

use std::net::IpAddr;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;
use url::{Host, Url};

const TIMEOUT: Duration = Duration::from_secs(300);

/// Checks the form of a repository address.
pub fn check_url(text: &str) -> Result<Url, String> {
    let url = Url::parse(text).map_err(|e| format!("The repository address is not valid: {e}"))?;
    if url.scheme() != "https" {
        return Err("The repository address has to start with https://".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("The repository address must not contain credentials. Upload reports from a build instead".into());
    }
    match url.host() {
        None => Err("The repository address has no host".into()),
        Some(Host::Ipv4(ip)) if !is_public(ip.into()) => Err("The repository address is not public".into()),
        Some(Host::Ipv6(ip)) if !is_public(ip.into()) => Err("The repository address is not public".into()),
        Some(_) => Ok(url),
    }
}

/// Branch names go to the command line and must not look like options.
pub fn check_branch(branch: &str) -> Result<(), String> {
    let allowed = |c: char| c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | '+' | '#');
    if branch.is_empty() || branch.starts_with('-') || branch.len() > 200 || !branch.chars().all(allowed) {
        return Err("The branch name is not valid".into());
    }
    Ok(())
}

/// Clones the latest state of a repository and returns the commit.
pub async fn clone(url: &str, branch: Option<&str>, target: &Path, max_mb: u64) -> Result<String, String> {
    let url = check_url(url)?;
    let host = url.host_str().unwrap_or_default().to_string();
    let port = url.port_or_known_default().unwrap_or(443);
    let addresses = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|_| format!("The host {host} is unknown"))?
        .map(|a| a.ip())
        .collect::<Vec<_>>();
    if addresses.is_empty() || !addresses.iter().all(|ip| is_public(*ip)) {
        return Err(format!("The host {host} is not public"));
    }
    // git connects to the address that was checked, not to what the name means a moment later.
    let list: Vec<String> = addresses.iter().map(IpAddr::to_string).collect();
    let resolve = format!("http.curloptResolve={host}:{port}:{}", list.join(","));

    // Older versions ignore the setting, and would connect to any address.
    let version = git().arg("--version").output().await.map_err(|e| format!("git could not be started: {e}"))?;
    if !supports_resolve(&String::from_utf8_lossy(&version.stdout)) {
        return Err("The server needs git 2.37 or newer".into());
    }

    let mut command = git();
    command.args([
        "-c",
        "protocol.allow=never",
        "-c",
        "protocol.https.allow=always",
        "-c",
        "http.followRedirects=false",
    ]);
    command.args(["-c", "core.symlinks=false", "-c", "core.hooksPath=/dev/null", "-c", "credential.helper=", "-c"]);
    command.arg(resolve).args(["clone", "--quiet", "--depth", "1", "--single-branch", "--no-tags"]);
    if let Some(branch) = branch {
        check_branch(branch)?;
        command.args(["--branch", branch]);
    }
    command.arg("--").arg(url.as_str()).arg(target);
    let mut child = command.spawn().map_err(|e| format!("git could not be started: {e}"))?;
    let stderr = child.stderr.take();
    let messages = tokio::spawn(async move {
        let mut text = Vec::new();
        if let Some(stderr) = stderr {
            use tokio::io::AsyncReadExt;
            let _ = stderr.take(16 * 1024).read_to_end(&mut text).await;
        }
        String::from_utf8_lossy(&text).into_owned()
    });
    let watch = async {
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let path = target.to_path_buf();
            if tokio::task::spawn_blocking(move || size_of(&path)).await.unwrap_or(0) > max_mb * 1024 * 1024 {
                return;
            }
        }
    };
    let status = tokio::select! {
        status = child.wait() => status.map_err(|e| format!("git failed: {e}"))?,
        _ = watch => return Err(format!("The repository is larger than {max_mb} MB")),
        _ = tokio::time::sleep(TIMEOUT) => return Err("Cloning took more than 5 minutes".into()),
    };
    if !status.success() {
        return Err(explain(&messages.await.unwrap_or_default(), branch));
    }
    let output = git().arg("-C").arg(target).args(["rev-parse", "HEAD"]).output().await;
    let output = output.map_err(|e| format!("git failed: {e}"))?;
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Whether git knows `http.curloptResolve`, judged by the output of `git --version`.
fn supports_resolve(version: &str) -> bool {
    let mut numbers = version.trim().trim_start_matches("git version ").split('.').map(|n| n.parse::<u32>().ok());
    (numbers.next().flatten(), numbers.next().flatten()) >= (Some(2), Some(37))
}

fn git() -> Command {
    let mut command = Command::new("git");
    // Neither the configuration of the server's account nor questions to its terminal.
    command
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" })
        .env("GIT_LFS_SKIP_SMUDGE", "1")
        .env("GCM_INTERACTIVE", "never")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command
}

fn explain(messages: &str, branch: Option<&str>) -> String {
    if messages.contains("could not read Username") || messages.contains("not found") && !messages.contains("branch") {
        return "The repository does not exist or is private. Reports of private repositories can be uploaded from a build"
            .into();
    }
    if messages.contains("Remote branch") {
        return format!("The repository has no branch {}", branch.unwrap_or_default());
    }
    if messages.contains("redirect") {
        return "The repository has moved. Enter its new address".into();
    }
    let line =
        messages.lines().rev().find(|l| l.starts_with("fatal:") || l.starts_with("error:")).unwrap_or("git failed");
    format!("The repository could not be cloned: {line}")
}

fn size_of(path: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(path) else { return 0 };
    let size = |e: std::fs::DirEntry| match e.metadata() {
        Ok(m) if m.is_dir() => size_of(&e.path()),
        Ok(m) => m.len(),
        Err(_) => 0,
    };
    entries.flatten().map(size).sum()
}

/// Whether an address belongs to the public internet and not to the network of the server.
fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_documentation()
                || a == 0
                || a >= 240
                || (a == 100 && (64..128).contains(&b))
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && (18..20).contains(&b)))
        }
        IpAddr::V6(ip) => {
            let s = ip.segments();
            // Only 2000::/3 is assigned. Within it, some ranges embed IPv4 addresses.
            (s[0] & 0xe000) == 0x2000 && s[0] != 0x2002 && !(s[0] == 0x2001 && (s[1] < 0x200 || s[1] == 0xdb8))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_versions_of_git_are_refused() {
        for good in ["git version 2.37.0\n", "git version 2.56.0.windows.1", "git version 3.0"] {
            assert!(supports_resolve(good), "{good}");
        }
        for bad in ["git version 2.36.9", "git version 1.99.0", "git version 2", "", "something else"] {
            assert!(!supports_resolve(bad), "{bad}");
        }
    }

    #[test]
    fn only_public_https_addresses_are_accepted() {
        check_url("https://github.com/rust-lang/log.git").unwrap();
        for bad in [
            "http://github.com/a/b",
            "file:///etc",
            "ext::sh -c id",
            "git@github.com:a/b.git",
            "https://user:pw@github.com/a/b",
            "https://127.0.0.1/a",
            "https://[::1]/a",
            "https://2130706433/a",
            "https://0x7f.1/a",
            "https://169.254.169.254/latest",
            "https://[::ffff:10.0.0.1]/a",
        ] {
            assert!(check_url(bad).is_err(), "{bad}");
        }
        for (ip, public) in [
            ("140.82.121.4", true),
            ("100.64.0.1", false),
            ("172.20.0.1", false),
            ("2606:50c0:8000::153", true),
            ("fd00::1", false),
            ("64:ff9b::a00:1", false),
            ("2002:a00:1::", false),
        ] {
            assert_eq!(is_public(ip.parse().unwrap()), public, "{ip}");
        }
    }

    #[test]
    fn branches_cannot_be_options() {
        assert!(check_branch("feature/x-1.0").is_ok());
        assert!(["", "--upload-pack=x", "a b", "a;b"].iter().all(|b| check_branch(b).is_err()));
    }

    #[tokio::test]
    async fn hosts_in_the_own_network_are_refused() {
        let error = clone("https://localhost/a", None, Path::new("unused"), 1).await.unwrap_err();
        assert_eq!(error, "The host localhost is not public");
    }
}
