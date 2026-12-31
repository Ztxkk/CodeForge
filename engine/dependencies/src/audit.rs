//! Lookup of known vulnerabilities in the OSV database (<https://osv.dev>).
//!
//! The lookup sends package names and versions to the service and is therefore opt-in.
//! Advisories are cached; the lists of affected packages are always requested anew.

use crate::{Dependency, Ecosystem};
use codeforge_core::Severity;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Duration;

pub const OSV_ENDPOINT: &str = "https://api.osv.dev";
const BATCH: usize = 500;
const MAX_RESPONSE: u64 = 64 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("vulnerability lookup at {url} failed: {source}")]
    Request { url: String, source: Box<ureq::Error> },
    #[error("unexpected answer of the vulnerability database: {0}")]
    Response(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vulnerability {
    pub id: String,
    /// Other identifiers, e.g. the CVE number.
    pub aliases: Vec<String>,
    pub summary: String,
    /// `None` when the advisory carries no rating.
    pub severity: Option<Severity>,
    /// Versions that contain a fix, as published.
    pub fixed: Vec<String>,
    /// Position in the list of dependencies that was passed in.
    pub dependency: usize,
}

pub struct Auditor {
    endpoint: String,
    cache: Option<PathBuf>,
    agent: ureq::Agent,
}

impl Auditor {
    /// `cache` is a directory for advisories.
    pub fn new(endpoint: &str, cache: Option<PathBuf>) -> Auditor {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(30)))
            .user_agent(concat!("codeforge/", env!("CARGO_PKG_VERSION")))
            .build();
        Auditor { endpoint: endpoint.trim_end_matches('/').to_string(), cache, agent: config.into() }
    }

    /// Checks all dependencies with an exact version. Each package version counts once.
    pub fn audit(&self, dependencies: &[Dependency]) -> Result<Vec<Vulnerability>, AuditError> {
        let mut unique: BTreeMap<(Ecosystem, &str, &str), usize> = BTreeMap::new();
        for (i, d) in dependencies.iter().enumerate().filter(|(_, d)| d.exact) {
            unique.entry((d.ecosystem, &d.name, &d.version)).or_insert(i);
        }
        let unique: Vec<_> = unique.into_iter().collect();
        let mut hits: BTreeSet<(usize, String)> = BTreeSet::new();
        for chunk in unique.chunks(BATCH) {
            let queries: Vec<Value> = chunk
                .iter()
                .map(|((ecosystem, name, version), _)| {
                    let name = if *ecosystem == Ecosystem::PyPI { normalized(name) } else { name.to_string() };
                    json!({"package": {"name": name, "ecosystem": ecosystem.id()}, "version": version})
                })
                .collect();
            let answer = self.post("/v1/querybatch", &json!({ "queries": queries }))?;
            let results = answer["results"].as_array().filter(|r| r.len() == chunk.len());
            let results = results.ok_or_else(|| {
                AuditError::Response("the number of results differs from the number of queries".into())
            })?;
            for (result, (_, dependency)) in results.iter().zip(chunk) {
                if result["next_page_token"].is_string() {
                    let name = &dependencies[*dependency].name;
                    return Err(AuditError::Response(format!("the list of advisories for `{name}` is incomplete")));
                }
                let ids = result["vulns"].as_array().into_iter().flatten().filter_map(|v| v["id"].as_str());
                hits.extend(ids.map(|id| (*dependency, id.to_string())));
            }
        }
        let mut advisories: BTreeMap<String, Value> = BTreeMap::new();
        let mut out = Vec::new();
        for (dependency, id) in hits {
            if !advisories.contains_key(&id) {
                advisories.insert(id.clone(), self.advisory(&id)?);
            }
            let advisory = &advisories[&id];
            if advisory["withdrawn"].is_string() {
                continue;
            }
            out.push(describe(id, advisory, dependency, &dependencies[dependency].name));
        }
        Ok(out)
    }

    fn advisory(&self, id: &str) -> Result<Value, AuditError> {
        if id.is_empty()
            || !id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            || id.contains("..")
        {
            return Err(AuditError::Response(format!("`{id}` is not a valid advisory id")));
        }
        let file = self.cache.as_ref().map(|dir| dir.join(format!("{id}.json")));
        if let Some(cached) =
            file.as_ref().and_then(|f| std::fs::read(f).ok()).and_then(|b| serde_json::from_slice(&b).ok())
        {
            return Ok(cached);
        }
        let url = format!("{}/v1/vulns/{id}", self.endpoint);
        let request = self.agent.get(&url).call();
        let mut response = request.map_err(|e| AuditError::Request { url: url.clone(), source: Box::new(e) })?;
        let advisory: Value = response
            .body_mut()
            .with_config()
            .limit(MAX_RESPONSE)
            .read_json()
            .map_err(|e| AuditError::Request { url, source: Box::new(e) })?;
        if let (Some(file), Some(dir)) = (file, &self.cache) {
            // The cache only saves time; the audit does not depend on it.
            let _ = std::fs::create_dir_all(dir).and_then(|()| std::fs::write(file, advisory.to_string()));
        }
        Ok(advisory)
    }

    fn post(&self, path: &str, body: &Value) -> Result<Value, AuditError> {
        let url = format!("{}{path}", self.endpoint);
        let fail = |e: ureq::Error| AuditError::Request { url: url.clone(), source: Box::new(e) };
        let mut response = self.agent.post(&url).send_json(body).map_err(fail)?;
        response.body_mut().with_config().limit(MAX_RESPONSE).read_json().map_err(fail)
    }
}

fn describe(id: String, advisory: &Value, dependency: usize, package: &str) -> Vulnerability {
    let texts = |v: &Value| {
        v.as_array().into_iter().flatten().filter_map(|a| a.as_str().map(str::to_string)).collect::<Vec<_>>()
    };
    let mut fixed = BTreeSet::new();
    for affected in
        advisory["affected"].as_array().into_iter().flatten().filter(|a| same_package(&a["package"]["name"], package))
    {
        for range in affected["ranges"].as_array().into_iter().flatten().filter(|r| r["type"] != "GIT") {
            let events = range["events"].as_array().into_iter().flatten();
            fixed.extend(events.filter_map(|e| e["fixed"].as_str().map(str::to_string)));
        }
    }
    let details = advisory["details"].as_str().unwrap_or("").lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    let summary = advisory["summary"].as_str().unwrap_or(details);
    Vulnerability {
        id,
        aliases: texts(&advisory["aliases"]),
        summary: summary.trim().trim_start_matches('#').trim().to_string(),
        severity: severity(advisory),
        fixed: fixed.into_iter().collect(),
        dependency,
    }
}

/// PyPI treats `Foo_Bar`, `foo.bar` and `foo-bar` as one name.
fn normalized(name: &str) -> String {
    name.split(['-', '_', '.']).filter(|p| !p.is_empty()).collect::<Vec<_>>().join("-").to_lowercase()
}

fn same_package(published: &Value, name: &str) -> bool {
    published.as_str().is_some_and(|p| p == name || normalized(p) == normalized(name))
}

fn severity(advisory: &Value) -> Option<Severity> {
    let named = match advisory["database_specific"]["severity"].as_str() {
        Some("LOW") => Some(Severity::Low),
        Some("MODERATE" | "MEDIUM") => Some(Severity::Medium),
        Some("HIGH") => Some(Severity::High),
        Some("CRITICAL") => Some(Severity::Critical),
        _ => None,
    };
    let scores = advisory["severity"].as_array().into_iter().flatten().filter_map(|s| cvss3(s["score"].as_str()?));
    named.or_else(|| {
        scores.max_by(f64::total_cmp).map(|score| match score {
            s if s >= 9.0 => Severity::Critical,
            s if s >= 7.0 => Severity::High,
            s if s >= 4.0 => Severity::Medium,
            _ => Severity::Low,
        })
    })
}

/// Base score of a CVSS 3.x vector, following the specification of FIRST.
fn cvss3(vector: &str) -> Option<f64> {
    let metrics: BTreeMap<&str, &str> =
        vector.strip_prefix("CVSS:3.")?.split('/').skip(1).filter_map(|m| m.split_once(':')).collect();
    let changed = *metrics.get("S")? == "C";
    let value = |metric: &str| -> Option<f64> {
        Some(match (metric, *metrics.get(metric)?) {
            ("AV", "N") | ("PR" | "UI", "N") => 0.85,
            ("AV", "A") | ("UI", "R") => 0.62,
            ("AV", "L") => 0.55,
            ("AV", "P") => 0.2,
            ("AC", "L") => 0.77,
            ("AC", "H") => 0.44,
            ("PR", "L") => {
                if changed {
                    0.68
                } else {
                    0.62
                }
            }
            ("PR", "H") => {
                if changed {
                    0.5
                } else {
                    0.27
                }
            }
            ("C" | "I" | "A", "H") => 0.56,
            ("C" | "I" | "A", "L") => 0.22,
            ("C" | "I" | "A", "N") => 0.0,
            _ => return None,
        })
    };
    let base = 1.0 - (1.0 - value("C")?) * (1.0 - value("I")?) * (1.0 - value("A")?);
    let impact = if changed { 7.52 * (base - 0.029) - 3.25 * (base - 0.02).powi(15) } else { 6.42 * base };
    let exploitability = 8.22 * value("AV")? * value("AC")? * value("PR")? * value("UI")?;
    if impact <= 0.0 {
        return Some(0.0);
    }
    let raw = if changed { 1.08 * (impact + exploitability) } else { impact + exploitability };
    // Rounds up to one decimal without floating point surprises.
    let scaled = (raw.min(10.0) * 100_000.0).round() as i64;
    Some(if scaled % 10_000 == 0 { scaled as f64 / 100_000.0 } else { (scaled / 10_000 + 1) as f64 / 10.0 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;

    #[test]
    fn computes_cvss_base_scores() {
        assert_eq!(cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), Some(9.8));
        assert_eq!(cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), Some(6.1));
        assert_eq!(cvss3("CVSS:3.0/AV:L/AC:H/PR:H/UI:N/S:U/C:L/I:N/A:N"), Some(1.9));
        assert_eq!(cvss3("CVSS:4.0/AV:N"), None);
    }

    /// Serves canned answers and records the requested paths and bodies.
    fn serve(answers: Vec<(&'static str, String)>) -> (String, std::thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for (expected, body) in answers {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let (mut line, mut length) = (String::new(), 0);
                reader.read_line(&mut line).unwrap();
                assert!(line.contains(expected), "{line}");
                loop {
                    let mut header = String::new();
                    reader.read_line(&mut header).unwrap();
                    if let Some(value) = header.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap();
                    }
                    if header.trim().is_empty() {
                        break;
                    }
                }
                let mut content = vec![0; length];
                reader.read_exact(&mut content).unwrap();
                seen.push(String::from_utf8(content).unwrap());
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            }
            seen
        });
        (url, handle)
    }

    fn dependency(name: &str, version: &str, exact: bool) -> Dependency {
        Dependency {
            ecosystem: Ecosystem::Npm,
            name: name.into(),
            version: version.into(),
            exact,
            dev: false,
            manifest: "m".into(),
            line: 1,
        }
    }

    #[test]
    fn combines_batch_results_with_advisory_details() {
        let advisory = json!({
            "id": "GHSA-1", "aliases": ["CVE-2020-1"], "summary": "Prototype pollution",
            "database_specific": {"severity": "HIGH"},
            "affected": [
                {"package": {"name": "lodash", "ecosystem": "npm"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]},
                {"package": {"name": "other", "ecosystem": "npm"}, "ranges": [{"type": "SEMVER", "events": [{"fixed": "9.9.9"}]}]}
            ]
        });
        let (url, server) = serve(vec![
            ("/v1/querybatch", json!({"results": [{"vulns": [{"id": "GHSA-1"}]}, {}]}).to_string()),
            ("/v1/vulns/GHSA-1", advisory.to_string()),
        ]);
        let dependencies = [
            dependency("range", "^1.0", false),
            dependency("lodash", "4.17.0", true),
            dependency("safe", "1.0.0", true),
            dependency("lodash", "4.17.0", true),
        ];
        let found = Auditor::new(&url, None).audit(&dependencies).unwrap();
        let sent = server.join().unwrap();
        assert!(!sent[0].contains("range") && sent[0].matches("lodash").count() == 1);
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].dependency, found[0].severity), (1, Some(Severity::High)));
        assert_eq!(found[0].fixed, ["4.17.21"]);
        assert_eq!(found[0].aliases, ["CVE-2020-1"]);
    }

    #[test]
    fn unreachable_service_and_odd_answers_are_errors() {
        let free = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let error = Auditor::new(&format!("http://{free}"), None).audit(&[dependency("a", "1.0.0", true)]).unwrap_err();
        assert!(matches!(error, AuditError::Request { .. }));
        let (url, server) = serve(vec![("/v1/querybatch", json!({"results": []}).to_string())]);
        assert!(matches!(
            Auditor::new(&url, None).audit(&[dependency("a", "1.0.0", true)]),
            Err(AuditError::Response(_))
        ));
        server.join().unwrap();
        assert!(Auditor::new("http://127.0.0.1:1", None).advisory("../../etc").is_err());
    }
}
