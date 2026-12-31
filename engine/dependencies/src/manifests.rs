//! Readers for manifests and lock files.

use codeforge_core::LineIndex;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::LazyLock;

/// Package registries, named as in the OSV database.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Ecosystem {
    #[serde(rename = "npm")]
    Npm,
    PyPI,
    #[serde(rename = "crates.io")]
    CratesIo,
    Go,
    Maven,
    Packagist,
    NuGet,
}

impl Ecosystem {
    pub fn id(self) -> &'static str {
        match self {
            Ecosystem::Npm => "npm",
            Ecosystem::PyPI => "PyPI",
            Ecosystem::CratesIo => "crates.io",
            Ecosystem::Go => "Go",
            Ecosystem::Maven => "Maven",
            Ecosystem::Packagist => "Packagist",
            Ecosystem::NuGet => "NuGet",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dependency {
    pub ecosystem: Ecosystem,
    pub name: String,
    /// Version or version range as written. Empty when the manifest does not state one.
    pub version: String,
    /// `version` is one concrete version and can be looked up.
    pub exact: bool,
    /// Used for development or tests only.
    pub dev: bool,
    pub manifest: String,
    pub line: u32,
}

/// Reads the dependencies of one manifest. The file name decides about the format.
pub fn parse(path: &str, text: &str) -> Result<Vec<Dependency>, String> {
    let name = path.rsplit('/').next().unwrap_or(path);
    let mut out = Out { path, text, index: LineIndex::new(text), found: Vec::new(), from: 0 };
    match name {
        "package.json" => package_json(&mut out)?,
        "package-lock.json" => package_lock(&mut out)?,
        "requirements.txt" => requirements(&mut out),
        "poetry.lock" => toml_lock(&mut out, Ecosystem::PyPI)?,
        "Cargo.lock" => toml_lock(&mut out, Ecosystem::CratesIo)?,
        "Cargo.toml" => cargo_toml(&mut out)?,
        "go.mod" => go_mod(&mut out),
        "composer.lock" => composer_lock(&mut out)?,
        "packages.lock.json" => nuget_lock(&mut out)?,
        "pom.xml" => pom(&mut out),
        "build.gradle" | "build.gradle.kts" => gradle(&mut out),
        _ if name.to_ascii_lowercase().ends_with(".csproj") => csproj(&mut out),
        _ => return Err(format!("`{name}` is not a supported manifest")),
    }
    Ok(out.found)
}

struct Out<'a> {
    path: &'a str,
    text: &'a str,
    index: LineIndex<'a>,
    found: Vec<Dependency>,
    /// Where the search for the next entry starts; lock files list entries in order.
    from: usize,
}

impl Out<'_> {
    fn add(&mut self, ecosystem: Ecosystem, name: &str, version: &str, dev: bool, offset: usize) {
        let version = version.trim();
        self.found.push(Dependency {
            ecosystem,
            name: name.to_string(),
            version: version.to_string(),
            exact: is_exact(version),
            dev,
            manifest: self.path.to_string(),
            line: self.index.line(offset as u32),
        });
    }

    /// Offset of `needle`, searched after the previous hit first.
    fn locate(&mut self, needle: &str) -> usize {
        let after = self.text[self.from..].find(needle).map(|i| i + self.from);
        let offset = after.or_else(|| self.text.find(needle)).unwrap_or(0);
        self.from = offset;
        offset
    }

    fn json(&self) -> Result<Value, String> {
        serde_json::from_str(self.text.trim_start_matches('\u{feff}')).map_err(|e| e.to_string())
    }
}

fn is_exact(version: &str) -> bool {
    let version = version.strip_prefix('v').unwrap_or(version);
    version.starts_with(|c: char| c.is_ascii_digit())
        && version.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | '_' | '!'))
}

fn package_json(out: &mut Out) -> Result<(), String> {
    let json = out.json()?;
    for (section, dev) in [("dependencies", false), ("optionalDependencies", false), ("devDependencies", true)] {
        out.from = 0;
        out.locate(&format!("\"{section}\""));
        for (name, version) in json[section].as_object().into_iter().flatten() {
            // serde_json sorts keys, so every search starts at the section again.
            let section_start = out.from;
            let offset = out.locate(&format!("\"{name}\""));
            out.from = section_start;
            out.add(Ecosystem::Npm, name, version.as_str().unwrap_or(""), dev, offset);
        }
    }
    Ok(())
}

fn package_lock(out: &mut Out) -> Result<(), String> {
    let json = out.json()?;
    if let Some(packages) = json["packages"].as_object() {
        for (path, package) in packages {
            let Some((_, name)) = path.rsplit_once("node_modules/") else { continue };
            // Workspace members are links without a version.
            let (Some(version), false) = (package["version"].as_str(), package["link"] == true) else { continue };
            // Aliases carry the real name.
            let name = package["name"].as_str().unwrap_or(name);
            out.from = 0;
            let offset = out.locate(&format!("\"{path}\""));
            let dev = package["dev"] == true || package["devOptional"] == true;
            out.add(Ecosystem::Npm, name, version, dev, offset);
        }
        return Ok(());
    }
    fn nested(out: &mut Out, dependencies: &Value) {
        for (name, package) in dependencies.as_object().into_iter().flatten() {
            if let Some(version) = package["version"].as_str() {
                out.from = 0;
                let offset = out.locate(&format!("\"{name}\""));
                out.add(Ecosystem::Npm, name, version, package["dev"] == true, offset);
            }
            nested(out, &package["dependencies"]);
        }
    }
    nested(out, &json["dependencies"]);
    Ok(())
}

fn requirements(out: &mut Out) {
    static LINE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?m)^[ \t]*([A-Za-z0-9][\w.-]*)(?:\[[^\]\n]*\])?[ \t]*((?:===?|~=|>=|<=|!=|>|<)[^;#\n\\]*)?")
            .unwrap()
    });
    let text = out.text;
    for found in LINE.captures_iter(text) {
        let version = found.get(2).map_or("", |m| m.as_str().trim());
        let version = version
            .strip_prefix("===")
            .or(version.strip_prefix("=="))
            .filter(|v| is_exact(v.trim()))
            .unwrap_or(version);
        out.add(Ecosystem::PyPI, &found[1], version, false, found.get(1).map_or(0, |m| m.start()));
    }
}

fn toml_lock(out: &mut Out, ecosystem: Ecosystem) -> Result<(), String> {
    #[derive(Deserialize)]
    struct Lock {
        #[serde(default)]
        package: Vec<Package>,
    }
    #[derive(Deserialize)]
    struct Package {
        name: String,
        version: String,
        source: Option<toml::Value>,
    }
    let lock: Lock = toml::from_str(out.text).map_err(|e| e.to_string())?;
    for package in lock.package {
        let offset = out.locate(&format!("name = \"{}\"", package.name));
        // Without a registry the crate belongs to the project itself.
        if ecosystem == Ecosystem::CratesIo && package.source.is_none() {
            continue;
        }
        out.add(ecosystem, &package.name, &package.version, false, offset);
    }
    Ok(())
}

fn go_mod(out: &mut Out) {
    static REQUIRE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?m)^\s*(?:require\s+)?([\w.-]+\.[\w-]+(?:/[\w.~-]+)*)[ \t]+(v[\w.+-]+)").unwrap()
    });
    let text = out.text;
    for found in REQUIRE.captures_iter(text) {
        let version = found[2].trim_start_matches('v').to_string();
        out.add(Ecosystem::Go, &found[1], &version, false, found.get(1).map_or(0, |m| m.start()));
    }
}

/// Module path declared by a `go.mod` file.
pub fn go_module(text: &str) -> Option<String> {
    let line = text.lines().find_map(|l| l.trim().strip_prefix("module "))?;
    Some(line.split("//").next()?.trim().trim_matches('"').to_string())
}

/// Requirements such as `1.0` mean "compatible with", so none of them is exact.
fn cargo_toml(out: &mut Out) -> Result<(), String> {
    let manifest: toml::Table = toml::from_str(out.text).map_err(|e| e.to_string())?;
    let workspace = manifest.get("workspace").and_then(toml::Value::as_table);
    let sections = [
        ("dependencies", &manifest, false),
        ("build-dependencies", &manifest, true),
        ("dev-dependencies", &manifest, true),
    ];
    for (section, table, dev) in sections.into_iter().chain(workspace.map(|w| ("dependencies", w, false))) {
        for (key, value) in table.get(section).and_then(toml::Value::as_table).into_iter().flatten() {
            let field = |name: &str| value.get(name).and_then(toml::Value::as_str);
            // Paths, repositories and entries of the workspace have no version here.
            let Some(version) = value.as_str().or_else(|| field("version")) else { continue };
            out.from = 0;
            let offset = out.locate(&format!("\n{key}")) + 1;
            out.add(Ecosystem::CratesIo, field("package").unwrap_or(key), version, dev, offset);
            if let Some(added) = out.found.last_mut() {
                added.exact = false;
            }
        }
    }
    Ok(())
}

/// Name under which other crates import the library of a `Cargo.toml`.
pub fn rust_crate(text: &str) -> Option<String> {
    let manifest: toml::Table = toml::from_str(text).ok()?;
    let name = |section: &str| manifest.get(section)?.get("name")?.as_str();
    Some(name("lib").or_else(|| name("package"))?.replace('-', "_"))
}

fn composer_lock(out: &mut Out) -> Result<(), String> {
    let json = out.json()?;
    for (section, dev) in [("packages", false), ("packages-dev", true)] {
        for package in json[section].as_array().into_iter().flatten() {
            if let (Some(name), Some(version)) = (package["name"].as_str(), package["version"].as_str()) {
                let offset = out.locate(&format!("\"name\": \"{name}\""));
                out.add(Ecosystem::Packagist, name, version.trim_start_matches('v'), dev, offset);
            }
        }
    }
    Ok(())
}

fn nuget_lock(out: &mut Out) -> Result<(), String> {
    let json = out.json()?;
    for packages in json["dependencies"].as_object().into_iter().flat_map(|frameworks| frameworks.values()) {
        for (name, package) in packages.as_object().into_iter().flatten() {
            if let Some(version) = package["resolved"].as_str() {
                out.from = 0;
                let offset = out.locate(&format!("\"{name}\""));
                out.add(Ecosystem::NuGet, name, version, false, offset);
            }
        }
    }
    Ok(())
}

// shortcut: XML manifests are read with regular expressions, parent and BOM versions stay
// unresolved; use an XML parser and the Maven model when those are needed.
fn pom(out: &mut Out) {
    static COMMENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?s)<!--.*?-->").unwrap());
    static PROPERTIES: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?s)<properties>(.*?)</properties>").unwrap());
    static PROPERTY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<([\w.-]+)>\s*([^<\s]+)\s*</").unwrap());
    static DEPENDENCY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?s)<dependency>(.*?)</dependency>").unwrap());
    // Blanking comments keeps the offsets.
    let text = COMMENT.replace_all(out.text, |c: &regex::Captures| c[0].replace(|c: char| c != '\n', " ")).into_owned();
    let mut properties = BTreeMap::new();
    for section in PROPERTIES.captures_iter(&text) {
        properties.extend(PROPERTY.captures_iter(&section[1]).map(|p| (p[1].to_string(), p[2].to_string())));
    }
    for found in DEPENDENCY.captures_iter(&text) {
        let fields: BTreeMap<String, String> =
            PROPERTY.captures_iter(&found[1]).map(|p| (p[1].to_string(), p[2].to_string())).collect();
        let (Some(group), Some(artifact)) = (fields.get("groupId"), fields.get("artifactId")) else { continue };
        let version = fields.get("version").map_or("", String::as_str);
        let version = version
            .strip_prefix("${")
            .and_then(|v| v.strip_suffix('}'))
            .and_then(|v| properties.get(v))
            .map_or(version, String::as_str);
        let dev = fields.get("scope").is_some_and(|s| s == "test");
        out.add(Ecosystem::Maven, &format!("{group}:{artifact}"), version, dev, found.get(0).map_or(0, |m| m.start()));
    }
}

fn gradle(out: &mut Out) {
    static LINE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?m)^[ \t]*(\w*(?:[iI]mplementation|[aA]pi|[cC]ompile|[cC]ompileOnly|[rR]untimeOnly|kapt|ksp|annotationProcessor))[ \t(]+(?:platform\()?["']([\w.-]+):([\w.-]+)(?::([^"'@:]+))?"#).unwrap()
    });
    let text = out.text;
    for found in LINE.captures_iter(text) {
        let version = found.get(4).map_or("", |m| m.as_str());
        let dev = found[1].to_lowercase().contains("test");
        out.add(
            Ecosystem::Maven,
            &format!("{}:{}", &found[2], &found[3]),
            version,
            dev,
            found.get(1).map_or(0, |m| m.start()),
        );
    }
}

fn csproj(out: &mut Out) {
    static REFERENCE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?s)<PackageReference\s+[^>]*?Include="([^"]+)"(?:[^>]*?Version="([^"]+)"|[^>/]*>\s*<Version>([^<]+)</Version>)?"#).unwrap()
    });
    let text = out.text;
    for found in REFERENCE.captures_iter(text) {
        let version = found.get(2).or(found.get(3)).map_or("", |m| m.as_str());
        out.add(Ecosystem::NuGet, &found[1], version, false, found.get(0).map_or(0, |m| m.start()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(path: &str, text: &str) -> Vec<(String, String, bool, bool, u32)> {
        parse(path, text).unwrap().into_iter().map(|d| (d.name, d.version, d.exact, d.dev, d.line)).collect()
    }

    fn entry(name: &str, version: &str, exact: bool, dev: bool, line: u32) -> (String, String, bool, bool, u32) {
        (name.into(), version.into(), exact, dev, line)
    }

    #[test]
    fn reads_npm_manifests_and_lock_files() {
        let text = "{\n \"name\": \"react\",\n \"dependencies\": {\n  \"react\": \"^18.0.0\"\n },\n \"devDependencies\": {\n  \"vite\": \"5.0.0\"\n }\n}";
        assert_eq!(
            list("a/package.json", text),
            [entry("react", "^18.0.0", false, false, 4), entry("vite", "5.0.0", true, true, 7)]
        );
        let lock = "{\"packages\": {\n\"\": {\"version\": \"1.0.0\"},\n\"node_modules/a\": {\"version\": \"1.2.3\"},\n\"node_modules/a/node_modules/@s/b\": {\"version\": \"2.0.0\", \"dev\": true},\n\"node_modules/w\": {\"link\": true}}}";
        assert_eq!(
            list("package-lock.json", lock),
            [entry("a", "1.2.3", true, false, 3), entry("@s/b", "2.0.0", true, true, 4)]
        );
        let old = "{\"dependencies\": {\"a\": {\"version\": \"1.0.0\", \"dependencies\": {\"b\": {\"version\": \"2.0.0\"}}}}}";
        assert_eq!(list("package-lock.json", old).len(), 2);
    }

    #[test]
    fn reads_python_rust_and_go() {
        let text = "# comment\n-r base.txt\nDjango==4.2.1  # pinned\nrequests[socks]>=2.0,<3\nflask\n";
        assert_eq!(
            list("requirements.txt", text),
            [
                entry("Django", "4.2.1", true, false, 3),
                entry("requests", ">=2.0,<3", false, false, 4),
                entry("flask", "", false, false, 5)
            ]
        );
        let lock = "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.1\"\nsource = \"registry+x\"\n";
        assert_eq!(list("Cargo.lock", lock), [entry("serde", "1.0.1", true, false, 6)]);
        assert_eq!(list("poetry.lock", lock).len(), 2);
        let cargo = "[package]\nname = \"my-app\"\n\n[dependencies]\nserde = \"1.0\"\nlocal = { path = \"x\" }\nweb = { package = \"axum\", version = \"0.8\" }\n\n[dev-dependencies]\ninsta = \"1\"\n";
        assert_eq!(rust_crate(cargo).unwrap(), "my_app");
        assert_eq!(rust_crate("[workspace]\nmembers = []\n"), None);
        assert_eq!(
            list("Cargo.toml", cargo),
            [
                entry("serde", "1.0", false, false, 5),
                entry("axum", "0.8", false, false, 7),
                entry("insta", "1", false, true, 10)
            ]
        );
        let go = "module example.com/app // main\n\ngo 1.22\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.0\n\tgolang.org/x/net v0.1.0 // indirect\n)\n";
        assert_eq!(go_module(go).unwrap(), "example.com/app");
        assert_eq!(
            list("go.mod", go),
            [
                entry("github.com/gin-gonic/gin", "1.9.0", true, false, 6),
                entry("golang.org/x/net", "0.1.0", true, false, 7)
            ]
        );
    }

    #[test]
    fn reads_jvm_dotnet_and_php() {
        let pom = "<project><properties><s.v>5.3.0</s.v></properties>\n<!-- <dependency><groupId>x</groupId><artifactId>y</artifactId></dependency> -->\n<dependency>\n<groupId>org.springframework</groupId><artifactId>spring-core</artifactId><version>${s.v}</version></dependency>\n<dependency><groupId>junit</groupId><artifactId>junit</artifactId><scope>test</scope></dependency></project>";
        assert_eq!(
            list("pom.xml", pom),
            [
                entry("org.springframework:spring-core", "5.3.0", true, false, 3),
                entry("junit:junit", "", false, true, 5)
            ]
        );
        let gradle = "dependencies {\n  implementation 'a.b:c:1.0'\n  testImplementation(\"d:e:2.0\")\n  implementation(platform(\"f:bom:3\"))\n  implementation project(':x')\n}";
        assert_eq!(
            list("build.gradle", gradle),
            [
                entry("a.b:c", "1.0", true, false, 2),
                entry("d:e", "2.0", true, true, 3),
                entry("f:bom", "3", true, false, 4)
            ]
        );
        let csproj = "<Project>\n<PackageReference Include=\"Newtonsoft.Json\" Version=\"12.0.1\" />\n<PackageReference Include=\"B\"><Version>2.0</Version></PackageReference></Project>";
        assert_eq!(
            list("App.csproj", csproj),
            [entry("Newtonsoft.Json", "12.0.1", true, false, 2), entry("B", "2.0", true, false, 3)]
        );
        let nuget =
            "{\"version\":1,\"dependencies\":{\"net8.0\":{\"A\":{\"type\":\"Direct\",\"resolved\":\"1.0.0\"}}}}";
        assert_eq!(list("packages.lock.json", nuget), [entry("A", "1.0.0", true, false, 1)]);
        let composer = "{\"packages\": [{\n\"name\": \"a/b\", \"version\": \"v1.0.0\"}], \"packages-dev\": [{\"name\": \"c/d\", \"version\": \"2.0.0\"}]}";
        assert_eq!(
            list("composer.lock", composer),
            [entry("a/b", "1.0.0", true, false, 2), entry("c/d", "2.0.0", true, true, 2)]
        );
    }

    #[test]
    fn reports_damaged_manifests() {
        assert!(parse("package.json", "{").is_err());
        assert!(parse("Cargo.lock", "[[package]").is_err());
        assert!(parse("setup.py", "").is_err());
    }
}
