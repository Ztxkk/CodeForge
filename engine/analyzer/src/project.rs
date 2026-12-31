//! Project stage: connects the per-file results and builds the report.

use crate::duplicates::{self, Region};
use crate::locate::{Locator, Place};
use crate::report::*;
use crate::{AnalyzeError, Analyzed, Manifest, Options, Phase, Spot, read};
use codeforge_core::discovery::{TEST_PATHS, glob_set};
use codeforge_core::{
    Assessment, Category, Confidence, Config, Domain, Evidence, Finding, Language, LineIndex, Location, Severity,
    Snippet, Span, Suppression,
};
use codeforge_dependencies::{Dependency, Vulnerability};
use codeforge_flow::interproc::{Propagation, StepKind, TaintPath};
use codeforge_flow::taint::{FunctionFacts, SourceKind};
use codeforge_languages::Token;
use codeforge_rules::RuleSet;
use codeforge_semantic::{DependencyGraph, Package, ProjectIndex, SourceUnit};
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Finding whose positions still are byte ranges.
struct Pending {
    rule: usize,
    spot: Spot,
    message: String,
    severity: Severity,
    confidence: Confidence,
    evidence: Vec<(Spot, String)>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn connect(
    name: String,
    files: &[Analyzed],
    manifests: Vec<Manifest>,
    config: &Config,
    rules: &RuleSet,
    options: &Options,
    diagnostics: &mut Vec<Diagnostic>,
    failed: u32,
) -> Result<Report, AnalyzeError> {
    let packages = manifests.iter().filter_map(|m| {
        let (directory, file) = m.path.rsplit_once('/').unwrap_or(("", &m.path));
        let text = m.text.as_ref().ok()?;
        let (language, name) = match file {
            "go.mod" => (Language::Go, codeforge_dependencies::go_module(text)?),
            "Cargo.toml" => (Language::Rust, codeforge_dependencies::rust_crate(text)?),
            _ => return None,
        };
        Some(Package { language, name, directory: directory.to_string() })
    });
    let units = files.iter().map(|f| SourceUnit { path: &f.path, symbols: &f.result.symbols }).collect();
    let index = ProjectIndex::new(units, packages.collect());

    let mut pending = file_findings(files, &index, rules);
    let ((taint, graph), duplication) = rayon::join(
        || rayon::join(|| taint_findings(files, &index, rules), || index.dependency_graph()),
        || {
            let tokens: Vec<&[Token]> = files.iter().map(|f| f.result.tokens.as_slice()).collect();
            duplicates::find(&tokens, config.thresholds.duplicate_tokens, config.thresholds.duplicate_lines)
        },
    );
    drop_weaker(&mut pending, &taint, rules);
    pending.extend(taint);
    pending.extend(cycle_findings(files, &graph, rules));

    let dependencies = read_manifests(&manifests, diagnostics);
    let vulnerabilities = match options.auditor {
        Some(auditor) => {
            options.report(Phase::Auditing);
            auditor.audit(&dependencies)?
        }
        None => Vec::new(),
    };

    options.report(Phase::Finishing);
    let places = resolve(files, &pending, diagnostics);
    let mut findings: Vec<Finding> = pending.iter().filter_map(|p| finish(p, files, &places, rules)).collect();
    findings.extend(duplicate_findings(files, &duplication, rules, diagnostics));
    findings.extend(vulnerability_findings(&manifests, &dependencies, &vulnerabilities, rules));
    discount_test_code(&mut findings)?;
    findings.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
    findings.dedup_by(|a, b| a.rule_id == b.rule_id && a.location == b.location && a.message == b.message);
    add_fingerprints(&mut findings);
    suppress(files, config, rules, &mut findings, diagnostics)?;
    for file in files {
        if let Some(line) = file.result.syntax_errors.first() {
            let count = file.result.syntax_errors.len();
            let message = format!(
                "{count} syntax {}; the affected code was analyzed as far as possible",
                if count == 1 { "error" } else { "errors" }
            );
            diagnostics.push(Diagnostic {
                path: file.path.clone(),
                line: Some(*line),
                kind: DiagnosticKind::SyntaxError,
                message,
            });
        }
    }

    let file_reports = file_reports(files, &duplication.lines, &findings);
    let summary = summarize(files, &file_reports, &findings);
    let comparison = options.baseline.map(|b| compare(b, &summary, &findings));
    let gate = evaluate_gate(&config.gate, &findings, summary.duplication_percent, failed, comparison.as_ref());
    Ok(Report {
        schema_version: REPORT_SCHEMA,
        tool: Tool {
            name: "CodeForge".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            rule_packs: rules.packs.iter().map(|p| format!("{} {}", p.id, p.version)).collect(),
        },
        project: Project { name, languages: language_stats(files) },
        analysis: AnalysisInfo {
            started_at: String::new(),
            duration_ms: 0,
            files_analyzed: 0,
            files_cached: 0,
            files_failed: failed,
            dependencies_audited: options.auditor.is_some(),
        },
        ratings: rate(&findings, summary.debt_ratio_percent, |domain| rules.covers(domain)),
        summary,
        gate,
        comparison,
        findings,
        files: file_reports,
        complex_functions: complex_functions(files),
        dependency_graph: graph,
        dependencies,
        diagnostics: Vec::new(),
        sources: if options.keep_sources { sources(files) } else { Vec::new() },
    })
}

/// Files that changed or vanished since they were analysed are left out: positions would be wrong.
fn sources(files: &[Analyzed]) -> Vec<SourceText> {
    let texts = files.par_iter().filter_map(|f| {
        let (text, _) = crate::read(&f.origin).ok()?;
        (blake3::hash(text.as_bytes()) == f.hash)
            .then(|| SourceText { path: f.path.clone(), text: crate::locate::blank(&text, &f.result.secrets) })
    });
    texts.collect()
}

fn file_findings(files: &[Analyzed], index: &ProjectIndex, rules: &RuleSet) -> Vec<Pending> {
    let mut out = Vec::new();
    // Names that other files import from a file are not unused there.
    let mut reexported: BTreeSet<(u32, &str)> = BTreeSet::new();
    for (file, analyzed) in files.iter().enumerate() {
        for (n, import) in analyzed.result.symbols.imports.iter().enumerate() {
            for target in index.import_targets(file as u32, n) {
                reexported.extend(import.names.iter().map(|name| (*target, &*name.name)));
            }
        }
    }
    for (file, analyzed) in files.iter().enumerate() {
        for raw in &analyzed.result.findings {
            if raw.imported.as_ref().is_some_and(|name| reexported.contains(&(file as u32, name))) {
                continue;
            }
            let rule = &rules.rules[raw.rule as usize];
            let spot = |span: Span| Spot { file: file as u32, span };
            out.push(Pending {
                rule: raw.rule as usize,
                spot: spot(raw.span),
                message: raw.message.clone(),
                severity: rule.severity,
                confidence: raw.confidence.unwrap_or(rule.confidence),
                evidence: raw.evidence.iter().map(|(span, text)| (spot(*span), text.clone())).collect(),
            });
        }
    }
    out
}

fn taint_findings(files: &[Analyzed], index: &ProjectIndex, rules: &RuleSet) -> Vec<Pending> {
    let facts: Vec<&[FunctionFacts]> = files.iter().map(|f| f.result.facts.as_slice()).collect();
    let paths = Propagation::new(index, &facts).paths();
    // Several sources can reach one sink. The most dangerous and most direct one explains it.
    let mut best: BTreeMap<(usize, u32, Span), &TaintPath> = BTreeMap::new();
    let weight = |p: &TaintPath| (p.source.kind as u8, p.steps.len(), p.source_file, p.source.span);
    for path in &paths {
        let (rule, matcher) = rules.taint_rule(path.rule);
        let sink = &files[path.sink_file as usize];
        if !matcher.sources.contains(&path.source.kind) || !rules.applies_to(rule, &sink.path, sink.language) {
            continue;
        }
        let entry = best.entry((rule, path.sink_file, path.sink_span)).or_insert(path);
        if weight(path) < weight(entry) {
            *entry = path;
        }
    }
    best.into_iter().map(|((rule, file, span), path)| taint_finding(rule, Spot { file, span }, path, rules)).collect()
}

fn taint_finding(rule: usize, sink: Spot, path: &TaintPath, rules: &RuleSet) -> Pending {
    let definition = &rules.rules[rule];
    let mut evidence = vec![(
        Spot { file: path.source_file, span: path.source.span },
        format!("Untrusted data enters here: {}", path.source.label),
    )];
    for step in &path.steps {
        let text = match step.kind {
            StepKind::Assign => "The data is stored",
            StepKind::Call => "The data is passed to a function",
            StepKind::Return => "The data is returned to the caller",
        };
        let spot = Spot { file: step.file, span: step.span };
        if evidence.last().is_some_and(|(last, _)| *last != spot) {
            evidence.push((spot, text.into()));
        }
    }
    evidence.push((sink, format!("The data reaches `{}`", path.sink_label)));
    // The person who starts a program usually controls its environment anyway.
    let local = path.source.kind == SourceKind::Local;
    let lower = |s: Severity| Severity::ALL[(s as usize).saturating_sub(1)];
    Pending {
        rule,
        spot: sink,
        message: rules.message(rule, &[("source", &path.source.label), ("sink", &path.sink_label)]),
        severity: if local { lower(definition.severity) } else { definition.severity },
        confidence: if local { definition.confidence.min(Confidence::Medium) } else { definition.confidence },
        evidence,
    }
}

/// A traced data flow makes the general warning about the same call redundant.
fn drop_weaker(pending: &mut Vec<Pending>, taint: &[Pending], rules: &RuleSet) {
    let mut traced: HashMap<(u32, &str), Vec<Span>> = HashMap::new();
    for p in taint {
        if let Some(cwe) = &rules.rules[p.rule].cwe {
            traced.entry((p.spot.file, cwe)).or_default().push(p.spot.span);
        }
    }
    pending.retain(|p| {
        let rule = &rules.rules[p.rule];
        let spans = rule
            .cwe
            .as_ref()
            .filter(|_| rule.assessment == Assessment::Potential)
            .and_then(|cwe| traced.get(&(p.spot.file, cwe)));
        !spans.into_iter().flatten().any(|s| s.contains(p.spot.span) || p.spot.span.contains(*s))
    });
}

fn cycle_findings(files: &[Analyzed], graph: &DependencyGraph, rules: &RuleSet) -> Vec<Pending> {
    let Some(rule) = rules.native("circular-dependency") else { return Vec::new() };
    let position: HashMap<&str, u32> = files.iter().enumerate().map(|(i, f)| (f.path.as_str(), i as u32)).collect();
    let edges: HashMap<(&str, &str), _> = graph.edges.iter().map(|e| ((e.from.as_str(), e.to.as_str()), e)).collect();
    let mut out = Vec::new();
    for cycle in &graph.cycles {
        let steps: Vec<_> = (0..cycle.len())
            .filter_map(|i| edges.get(&(cycle[i].as_str(), cycle[(i + 1) % cycle.len()].as_str())))
            .collect();
        let spots: Vec<(Spot, String)> = steps
            .iter()
            .filter_map(|e| {
                let span = Span { start: e.offset, end: e.offset + 1 };
                Some((
                    Spot { file: *position.get(e.file.as_str())?, span },
                    format!("`{}` depends on `{}`", e.from, e.to),
                ))
            })
            .collect();
        let Some((first, _)) = spots.first() else { continue };
        let file = &files[first.file as usize];
        if !rules.applies_to(rule, &file.path, file.language) {
            continue;
        }
        let mut names: Vec<&str> = cycle.iter().map(String::as_str).collect();
        names.push(&cycle[0]);
        let message =
            rules.message(rule, &[("value", &format!("{} modules", cycle.len())), ("name", &names.join(" -> "))]);
        let definition = &rules.rules[rule];
        out.push(Pending {
            rule,
            spot: *first,
            message,
            severity: definition.severity,
            confidence: definition.confidence,
            evidence: spots.clone(),
        });
    }
    out
}

/// Reads each file that has findings once more and converts byte ranges to places.
fn resolve(files: &[Analyzed], pending: &[Pending], diagnostics: &mut Vec<Diagnostic>) -> HashMap<Spot, Place> {
    let mut wanted: BTreeMap<u32, BTreeSet<Span>> = BTreeMap::new();
    for p in pending {
        for spot in std::iter::once(&p.spot).chain(p.evidence.iter().map(|(s, _)| s)) {
            wanted.entry(spot.file).or_default().insert(spot.span);
        }
    }
    let wanted: Vec<_> = wanted.into_iter().collect();
    let resolved: Vec<Result<Vec<(Spot, Place)>, u32>> = wanted
        .into_par_iter()
        .map(|(file, spans)| {
            let analyzed = &files[file as usize];
            let text = read(&analyzed.origin)
                .ok()
                .map(|(text, _)| text)
                .filter(|t| blake3::hash(t.as_bytes()) == analyzed.hash)
                .ok_or(file)?;
            let locator = Locator::new(&analyzed.path, &text, &analyzed.result.secrets);
            Ok(spans.into_iter().map(|span| (Spot { file, span }, locator.place(span))).collect())
        })
        .collect();
    let mut places = HashMap::new();
    for result in resolved {
        match result {
            Ok(found) => places.extend(found),
            Err(file) => diagnostics.push(Diagnostic {
                path: files[file as usize].path.clone(),
                line: None,
                kind: DiagnosticKind::Failure,
                message: "the file changed during the analysis; its findings are left out".into(),
            }),
        }
    }
    places
}

fn finish(pending: &Pending, files: &[Analyzed], places: &HashMap<Spot, Place>, rules: &RuleSet) -> Option<Finding> {
    let place = places.get(&pending.spot)?;
    let mut evidence: Vec<Evidence> = Vec::new();
    for (i, (spot, message)) in pending.evidence.iter().enumerate() {
        let Some(place) = places.get(spot) else { continue };
        // Steps on one line, as in `run(sys.argv[1])`, read as one. Start and end always stay.
        let is_step = i > 0 && i + 1 < pending.evidence.len();
        let repeats = |last: &Evidence| {
            last.location.path == place.location.path && last.location.start_line == place.location.start_line
        };
        if is_step && evidence.last().is_some_and(repeats) {
            continue;
        }
        evidence.push(Evidence {
            location: place.location.clone(),
            message: message.clone(),
            code: place.code.clone(),
        });
    }
    let mut finding =
        new_finding(rules, pending.rule, pending.message.clone(), place.location.clone(), place.snippet.clone());
    finding.severity = pending.severity;
    finding.confidence = pending.confidence;
    finding.language = Some(files[pending.spot.file as usize].language);
    finding.evidence = evidence;
    Some(finding)
}

fn new_finding(rules: &RuleSet, rule: usize, message: String, location: Location, snippet: Snippet) -> Finding {
    let rule = &rules.rules[rule];
    Finding {
        rule_id: rule.id.clone(),
        title: rule.title.clone(),
        message,
        severity: rule.severity,
        confidence: rule.confidence,
        assessment: rule.assessment,
        category: rule.category,
        domain: rule.category.domain(),
        language: None,
        cwe: rule.cwe.clone(),
        location,
        snippet,
        evidence: Vec::new(),
        remediation: rule.remediation.clone(),
        effort_minutes: rule.effort,
        fingerprint: String::new(),
        suppression: None,
    }
}

fn duplicate_findings(
    files: &[Analyzed],
    duplication: &duplicates::Duplication,
    rules: &RuleSet,
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<Finding> {
    let Some(rule) = rules.native("duplicate-code") else { return Vec::new() };
    // Clones are known by line, all other findings by byte range.
    let line_span = |text: &str, region: Region| {
        let index = LineIndex::new(text);
        let start = index.line_text(region.start_line).as_ptr() as usize - text.as_ptr() as usize;
        let last = index.line_text(region.end_line);
        Span::new(start, last.as_ptr() as usize - text.as_ptr() as usize + last.len())
    };
    let place = |region: Region| -> Option<Place> {
        let file = &files[region.file as usize];
        let text = read(&file.origin).ok().map(|(t, _)| t).filter(|t| blake3::hash(t.as_bytes()) == file.hash)?;
        Some(Locator::new(&file.path, &text, &file.result.secrets).place(line_span(&text, region)))
    };
    let relevant = duplication.duplicates.par_iter().filter(|d| {
        let file = &files[d.copy.file as usize];
        rules.applies_to(rule, &file.path, file.language)
    });
    let found: Vec<Option<Finding>> = relevant
        .map(|d| {
            let (copy, original) = (place(d.copy)?, place(d.original)?);
            let lines = d.copy.end_line - d.copy.start_line + 1;
            let at = format!("`{}`, line {}", original.location.path, original.location.start_line);
            let message = rules.message(rule, &[("value", &format!("{lines} lines")), ("name", &at)]);
            let mut finding = new_finding(rules, rule, message, copy.location.clone(), copy.snippet);
            finding.language = Some(files[d.copy.file as usize].language);
            finding.evidence = vec![
                Evidence { location: original.location, message: "first occurrence".into(), code: original.code },
                Evidence { location: copy.location, message: "repeated here".into(), code: copy.code },
            ];
            Some(finding)
        })
        .collect();
    let missing = found.iter().filter(|f| f.is_none()).count();
    if missing > 0 {
        let message = format!("files changed during the analysis; {missing} duplicated blocks are left out");
        diagnostics.push(Diagnostic { path: String::new(), line: None, kind: DiagnosticKind::Failure, message });
    }
    found.into_iter().flatten().collect()
}

fn read_manifests(manifests: &[Manifest], diagnostics: &mut Vec<Diagnostic>) -> Vec<Dependency> {
    let mut out = Vec::new();
    for manifest in manifests {
        let parsed = manifest
            .text
            .as_ref()
            .map_err(String::clone)
            .and_then(|text| codeforge_dependencies::parse(&manifest.path, text));
        match parsed {
            Ok(dependencies) => out.extend(dependencies),
            Err(message) => diagnostics.push(Diagnostic {
                path: manifest.path.clone(),
                line: None,
                kind: DiagnosticKind::Skipped,
                message: format!("dependencies could not be read: {message}"),
            }),
        }
    }
    out
}

fn vulnerability_findings(
    manifests: &[Manifest],
    dependencies: &[Dependency],
    vulnerabilities: &[Vulnerability],
    rules: &RuleSet,
) -> Vec<Finding> {
    let Some(rule) = rules.native("vulnerable-dependency") else { return Vec::new() };
    let mut out = Vec::new();
    for v in vulnerabilities {
        let dependency = &dependencies[v.dependency];
        let text = manifests
            .iter()
            .find(|m| m.path == dependency.manifest)
            .and_then(|m| m.text.as_ref().ok())
            .map_or("", String::as_str);
        let index = LineIndex::new(text);
        let line = index.line_text(dependency.line);
        let start = (line.as_ptr() as usize).saturating_sub(text.as_ptr() as usize);
        let place = Locator::new(&dependency.manifest, text, &[]).place(Span::new(start, start + line.len()));
        let known_as = v
            .aliases
            .iter()
            .find(|a| a.starts_with("CVE-"))
            .map_or_else(|| v.id.clone(), |cve| format!("{cve} ({})", v.id));
        let message = format!("`{}` {} is affected by {known_as}: {}", dependency.name, dependency.version, v.summary);
        let mut finding = new_finding(rules, rule, message, place.location.clone(), place.snippet);
        finding.severity = v.severity.unwrap_or(finding.severity);
        finding.remediation = match v.fixed.as_slice() {
            [] => {
                "No fixed version is published. Replace the dependency or check whether the affected function is used."
                    .into()
            }
            fixed => format!("Update `{}` to a fixed version: {}.", dependency.name, fixed.join(", ")),
        };
        finding.evidence.push(Evidence {
            location: place.location,
            message: format!("advisory: https://osv.dev/vulnerability/{}", v.id),
            code: place.code,
        });
        out.push(finding);
    }
    out
}

/// Test code does unsafe things on purpose and never runs in production. A secret in it is still a leak.
fn discount_test_code(findings: &mut [Finding]) -> Result<(), AnalyzeError> {
    let tests = glob_set(TEST_PATHS)?;
    for finding in findings.iter_mut().filter(|f| f.language.is_some() && f.domain == Domain::Security) {
        if finding.category != Category::Secrets && tests.is_match(&finding.location.path) {
            finding.confidence = Confidence::Low;
        }
    }
    Ok(())
}

/// Identity from rule, file and code instead of line numbers, so that it survives edits
/// elsewhere in the file. Equal lines are numbered.
fn add_fingerprints(findings: &mut [Finding]) {
    let mut seen: HashMap<[u8; 32], u32> = HashMap::new();
    for finding in findings {
        let offset = finding.location.start_line.saturating_sub(finding.snippet.start_line) as usize;
        let code: String = finding.snippet.lines.get(offset).map_or("", String::as_str).split_whitespace().collect();
        // Several advisories can concern one line of a manifest.
        let detail = if finding.domain == Domain::Security && finding.language.is_none() {
            finding.message.as_str()
        } else {
            ""
        };
        let base =
            blake3::hash([finding.rule_id.as_str(), &finding.location.path, &code, detail].join("\0").as_bytes());
        let count = seen.entry(*base.as_bytes()).or_default();
        let identity = blake3::hash(format!("{base}:{count}").as_bytes());
        *count += 1;
        finding.fingerprint = identity.to_hex()[..24].to_string();
    }
}

fn suppress(
    files: &[Analyzed],
    config: &Config,
    rules: &RuleSet,
    findings: &mut [Finding],
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<(), AnalyzeError> {
    let by_path: HashMap<&str, &Analyzed> = files.iter().map(|f| (f.path.as_str(), f)).collect();
    let exclusions = config
        .rules
        .exclude
        .iter()
        .map(|e| Ok((e, glob_set(&e.paths)?)))
        .collect::<Result<Vec<_>, codeforge_core::ConfigError>>()?;
    for finding in findings {
        let inline = by_path.get(finding.location.path.as_str()).and_then(|f| {
            f.result.suppressions.iter().find(|s| {
                let covers =
                    s.line.is_none_or(|l| (finding.location.start_line..=finding.location.end_line).contains(&l));
                covers && s.rules.contains(&finding.rule_id)
            })
        });
        let configured = || {
            let hit = exclusions.iter().find(|(e, paths)| {
                (e.rule == "*" || e.rule == finding.rule_id) && paths.is_match(&finding.location.path)
            });
            hit.map(|(e, _)| Suppression { kind: "config".into(), reason: e.reason.clone() })
        };
        finding.suppression =
            inline.map(|s| Suppression { kind: "inline".into(), reason: s.reason.clone() }).or_else(configured);
    }
    for file in files {
        let mut warn = |line: Option<u32>, message: String| {
            diagnostics.push(Diagnostic { path: file.path.clone(), line, kind: DiagnosticKind::Warning, message });
        };
        for line in &file.result.incomplete_suppressions {
            warn(
                Some(*line),
                "incomplete suppression has no effect; expected `codeforge:ignore <rule ids> -- <reason>`".into(),
            );
        }
        for suppression in &file.result.suppressions {
            for id in suppression.rules.iter().filter(|id| rules.find(id).is_none()) {
                warn(suppression.line, format!("suppression refers to unknown rule `{id}`"));
            }
        }
    }
    Ok(())
}

fn file_reports(files: &[Analyzed], duplicated_lines: &[u32], findings: &[Finding]) -> Vec<FileReport> {
    let mut counts: HashMap<&str, u32> = HashMap::new();
    findings.iter().filter(|f| f.is_open()).for_each(|f| *counts.entry(&f.location.path).or_default() += 1);
    files
        .iter()
        .zip(duplicated_lines)
        .map(|(f, duplicated)| FileReport {
            path: f.path.clone(),
            language: f.language,
            lines: f.result.total_lines,
            code_lines: f.result.code_lines,
            comment_lines: f.result.comment_lines,
            functions: f.result.functions.len() as u32,
            cyclomatic: f.result.functions.iter().map(|m| m.cyclomatic).sum(),
            cognitive: f.result.functions.iter().map(|m| m.cognitive).sum(),
            duplicated_lines: *duplicated,
            findings: counts.get(f.path.as_str()).copied().unwrap_or(0),
        })
        .collect()
}

fn language_stats(files: &[Analyzed]) -> Vec<LanguageStats> {
    let mut stats: BTreeMap<&str, LanguageStats> = BTreeMap::new();
    for file in files {
        let entry = stats.entry(file.language.id()).or_insert(LanguageStats {
            language: file.language,
            files: 0,
            code_lines: 0,
        });
        entry.files += 1;
        entry.code_lines += file.result.code_lines;
    }
    let mut stats: Vec<LanguageStats> = stats.into_values().collect();
    stats.sort_by_key(|s| std::cmp::Reverse(s.code_lines));
    stats
}

fn complex_functions(files: &[Analyzed]) -> Vec<FunctionReport> {
    let mut all: Vec<FunctionReport> = files
        .iter()
        .flat_map(|f| {
            f.result.functions.iter().map(|m| FunctionReport {
                name: m.name.clone(),
                path: f.path.clone(),
                line: m.line,
                lines: m.lines,
                parameters: m.parameters,
                cyclomatic: m.cyclomatic,
                cognitive: m.cognitive,
                nesting: m.nesting,
            })
        })
        .collect();
    all.sort_by(|a, b| (b.cyclomatic, b.cognitive, &a.path, a.line).cmp(&(a.cyclomatic, a.cognitive, &b.path, b.line)));
    all.truncate(50);
    all
}

fn summarize(files: &[Analyzed], reports: &[FileReport], findings: &[Finding]) -> Summary {
    let sum = |value: fn(&FileReport) -> u32| reports.iter().map(value).sum::<u32>();
    let mut summary = Summary {
        files: files.len() as u32,
        lines: sum(|f| f.lines),
        code_lines: sum(|f| f.code_lines),
        comment_lines: sum(|f| f.comment_lines),
        functions: sum(|f| f.functions),
        duplicated_lines: sum(|f| f.duplicated_lines),
        ..Default::default()
    };
    summary.count(findings);
    if summary.lines > 0 {
        summary.duplication_percent = round(f64::from(summary.duplicated_lines) * 100.0 / f64::from(summary.lines));
    }
    summary.complexity = complexity_stats(files);
    summary
}

fn complexity_stats(files: &[Analyzed]) -> ComplexityStats {
    let ranges = [(1, Some(5)), (6, Some(10)), (11, Some(15)), (16, Some(25)), (26, None)];
    let mut stats = ComplexityStats {
        distribution: ranges.map(|(from, to)| ComplexityBucket { from, to, functions: 0 }).to_vec(),
        ..Default::default()
    };
    let functions: Vec<_> = files.iter().flat_map(|f| &f.result.functions).collect();
    for f in &functions {
        stats.cyclomatic_total += f.cyclomatic;
        stats.cognitive_total += f.cognitive;
        stats.cyclomatic_max = stats.cyclomatic_max.max(f.cyclomatic);
        stats.cognitive_max = stats.cognitive_max.max(f.cognitive);
        if let Some(bucket) = stats.distribution.iter_mut().find(|b| b.to.is_none_or(|to| f.cyclomatic <= to)) {
            bucket.functions += 1;
        }
    }
    if !functions.is_empty() {
        stats.cyclomatic_average = round(f64::from(stats.cyclomatic_total) / functions.len() as f64);
    }
    stats
}
