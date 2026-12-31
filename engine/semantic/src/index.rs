//! Project-wide symbol index, import resolution, call resolution and dependency graph.

use crate::{Callee, FileSymbols};
use codeforge_core::{Language, Name};
use codeforge_ir::{FunctionId, FunctionKind, Import, TypeId, base_type_name};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub struct SourceUnit<'a> {
    /// Project-relative path with `/` separators.
    pub path: &'a str,
    pub symbols: &'a FileSymbols,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct FunctionKey {
    pub file: u32,
    pub function: FunctionId,
}

type TypeKey = (u32, TypeId);

/// Virtual calls are only followed when the number of candidates stays small.
const MAX_TARGETS: usize = 8;

pub struct ProjectIndex<'a> {
    files: Vec<SourceUnit<'a>>,
    by_path: HashMap<&'a str, u32>,
    /// Last path segment to files, for suffix matching.
    by_file_name: HashMap<&'a str, Vec<u32>>,
    types: HashMap<(Family, &'a str), Vec<TypeKey>>,
    subtypes: HashMap<(Family, &'a str), Vec<TypeKey>>,
    namespaces: HashMap<&'a str, Vec<u32>>,
    /// Top-level functions by name.
    functions: HashMap<(Family, &'a str), Vec<FunctionKey>>,
    packages: Vec<Package>,
    /// Resolved targets per file and import.
    imports: Vec<Vec<Vec<u32>>>,
}

/// Name under which the code of a directory is imported, as declared in a manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    pub language: Language,
    /// Module path of a `go.mod`, or name of a Rust crate as it appears in `use`.
    pub name: String,
    pub directory: String,
}

/// Languages that can call each other directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Family {
    Jvm,
    Ecma,
    C,
    Other(Language),
}

impl Family {
    fn of(language: Language) -> Family {
        match language {
            Language::Java | Language::Kotlin => Family::Jvm,
            Language::JavaScript | Language::TypeScript => Family::Ecma,
            Language::C | Language::Cpp => Family::C,
            other => Family::Other(other),
        }
    }
}

fn directory(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

/// Joins and normalises `.` and `..` segments. `None` if the path leaves the project.
fn join(base: &str, relative: &str) -> Option<String> {
    let mut parts: Vec<&str> = base.split('/').filter(|p| !p.is_empty()).collect();
    for part in relative.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            _ => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

impl<'a> ProjectIndex<'a> {
    pub fn new(files: Vec<SourceUnit<'a>>, packages: Vec<Package>) -> Self {
        let mut index = ProjectIndex {
            by_path: HashMap::new(),
            by_file_name: HashMap::new(),
            types: HashMap::new(),
            subtypes: HashMap::new(),
            namespaces: HashMap::new(),
            functions: HashMap::new(),
            packages,
            imports: Vec::new(),
            files,
        };
        for (i, unit) in index.files.iter().enumerate() {
            let file = i as u32;
            let family = Family::of(unit.symbols.language);
            index.by_path.insert(unit.path, file);
            index.by_file_name.entry(unit.path.rsplit('/').next().unwrap_or(unit.path)).or_default().push(file);
            if let Some(namespace) = &unit.symbols.namespace {
                index.namespaces.entry(namespace).or_default().push(file);
            }
            for (t, ty) in unit.symbols.types.iter().enumerate() {
                index.types.entry((family, &ty.name)).or_default().push((file, t as TypeId));
                for base in &ty.supertypes {
                    index.subtypes.entry((family, base)).or_default().push((file, t as TypeId));
                }
            }
            for (f, function) in unit.symbols.functions.iter().enumerate() {
                let is_free = matches!(function.kind, FunctionKind::Function | FunctionKind::Lambda);
                if function.top_level && is_free && !function.is_abstract {
                    let key = FunctionKey { file, function: f as FunctionId };
                    index.functions.entry((family, &function.name)).or_default().push(key);
                }
            }
        }
        index.imports = (0..index.files.len() as u32)
            .map(|file| {
                let imports = &index.files[file as usize].symbols.imports;
                imports.iter().map(|import| index.resolve_import(file, import)).collect()
            })
            .collect();
        index
    }

    pub fn files(&self) -> &[SourceUnit<'a>] {
        &self.files
    }

    pub fn function(&self, key: FunctionKey) -> &'a crate::FunctionSymbol {
        &self.files[key.file as usize].symbols.functions[key.function as usize]
    }

    /// Files an import refers to. Empty for libraries outside of the project.
    pub fn import_targets(&self, file: u32, import: usize) -> &[u32] {
        &self.imports[file as usize][import]
    }

    // ---- imports ------------------------------------------------------------------------

    fn first_existing(&self, candidates: impl IntoIterator<Item = String>) -> Option<u32> {
        candidates.into_iter().find_map(|c| self.by_path.get(c.as_str()).copied())
    }

    /// File whose path ends with `suffix`; the one sharing the longest prefix with `near` wins.
    fn by_suffix(&self, suffix: &str, near: &str) -> Option<u32> {
        let name = suffix.rsplit('/').next()?;
        let shared = |path: &str| path.split('/').zip(near.split('/')).take_while(|(a, b)| a == b).count();
        let matches = self.by_file_name.get(name)?.iter().copied().filter(|f| {
            let path = self.files[*f as usize].path;
            path == suffix || path.strip_suffix(suffix).is_some_and(|p| p.ends_with('/'))
        });
        matches.max_by_key(|f| (shared(self.files[*f as usize].path), std::cmp::Reverse(*f)))
    }

    /// Absolute import that does not start at the project root. The directory that holds the
    /// module is a source root and therefore not itself a package.
    fn python_module(&self, candidates: &[String], dir: &str, near: &str) -> Option<u32> {
        // `import logging` next to a file `utils/logging.py` still means the standard library.
        const STANDARD: &[&str] = &[
            "abc",
            "ast",
            "calendar",
            "cmd",
            "code",
            "collections",
            "config",
            "copy",
            "csv",
            "datetime",
            "email",
            "enum",
            "errno",
            "glob",
            "html",
            "http",
            "inspect",
            "io",
            "json",
            "logging",
            "math",
            "numbers",
            "operator",
            "os",
            "parser",
            "platform",
            "profile",
            "queue",
            "random",
            "re",
            "resource",
            "select",
            "signal",
            "site",
            "socket",
            "ssl",
            "stat",
            "statistics",
            "string",
            "struct",
            "subprocess",
            "sys",
            "test",
            "time",
            "token",
            "trace",
            "types",
            "typing",
            "uuid",
            "warnings",
            "xml",
        ];
        let is_package = |dir: &str| join(dir, "__init__.py").is_some_and(|p| self.by_path.contains_key(p.as_str()));
        if !is_package(dir)
            && let Some(sibling) = self.first_existing(candidates.iter().filter_map(|c| join(dir, c)))
        {
            return Some(sibling);
        }
        let top = candidates[0].trim_end_matches(".py").split('/').next().unwrap_or("");
        if STANDARD.contains(&top) {
            return None;
        }
        candidates.iter().find_map(|suffix| {
            let found = self.by_suffix(suffix, near)?;
            let root = self.files[found as usize].path.strip_suffix(suffix.as_str())?.trim_end_matches('/');
            (!is_package(root)).then_some(found)
        })
    }

    fn resolve_import(&self, file: u32, import: &Import) -> Vec<u32> {
        let unit = &self.files[file as usize];
        let dir = directory(unit.path);
        let module = &*import.module;
        let mut out: BTreeSet<u32> = BTreeSet::new();
        match unit.symbols.language {
            Language::Java | Language::Kotlin | Language::CSharp | Language::Php if !module.ends_with(".php") => {
                let in_namespace = self.namespaces.get(module).map(Vec::as_slice).unwrap_or_default();
                if import.wildcard || import.names.is_empty() {
                    // Only the files whose types are really used.
                    let used = |f: &&u32| {
                        let types = &self.files[**f as usize].symbols.types;
                        types.iter().any(|t| unit.symbols.type_references.binary_search(&t.name).is_ok())
                    };
                    out.extend(in_namespace.iter().filter(used));
                } else {
                    let declares = |f: &&u32| {
                        let symbols = self.files[**f as usize].symbols;
                        import.names.iter().any(|n| {
                            symbols.types.iter().any(|t| t.name == n.name)
                                || symbols.functions.iter().any(|f| f.top_level && f.name == n.name)
                        })
                    };
                    out.extend(in_namespace.iter().filter(declares));
                    // `import static a.B.c`: the namespace is the class.
                    if out.is_empty()
                        && let Some((package, class)) = module.rsplit_once('.')
                    {
                        let files = self.namespaces.get(package).map(Vec::as_slice).unwrap_or_default();
                        let has = |f: &&u32| self.files[**f as usize].symbols.types.iter().any(|t| &*t.name == class);
                        out.extend(files.iter().filter(has));
                    }
                }
            }
            Language::Python => {
                let levels = module.bytes().take_while(|b| *b == b'.').count();
                let rest = module[levels..].replace('.', "/");
                let find = |path: &str| {
                    let candidates = [format!("{path}.py"), format!("{path}/__init__.py"), format!("{path}.pyi")];
                    if levels > 0 {
                        return self.first_existing(candidates);
                    }
                    self.first_existing(candidates.iter().cloned())
                        .or_else(|| self.python_module(&candidates, dir, unit.path))
                };
                let base = if levels > 0 {
                    let up = "../".repeat(levels - 1);
                    match join(dir, &format!("{up}{rest}")) {
                        Some(base) => base,
                        None => return Vec::new(),
                    }
                } else {
                    rest
                };
                // `from package import module`
                for name in &import.names {
                    let path = if base.is_empty() { name.name.to_string() } else { format!("{base}/{}", name.name) };
                    out.extend(find(&path));
                }
                if out.len() < import.names.len().max(1) {
                    out.extend(find(&base));
                }
            }
            Language::JavaScript | Language::TypeScript => {
                let base = if module.starts_with('.') {
                    join(dir, module)
                } else {
                    // `src/...` and `@/...` style absolute imports
                    let bare = module.strip_prefix("@/").or(module.strip_prefix("~/")).unwrap_or(module);
                    bare.contains('/').then(|| bare.to_string())
                };
                let Some(base) = base else { return Vec::new() };
                const EXTENSIONS: [&str; 8] = ["ts", "tsx", "js", "jsx", "mjs", "cjs", "mts", "d.ts"];
                let mut candidates = vec![base.clone()];
                // TypeScript sources are imported with their output extension.
                if let Some(stem) = base.strip_suffix(".js") {
                    candidates.extend([format!("{stem}.ts"), format!("{stem}.tsx")]);
                }
                candidates.extend(EXTENSIONS.iter().map(|e| format!("{base}.{e}")));
                candidates.extend(EXTENSIONS.iter().map(|e| format!("{base}/index.{e}")));
                let found = self.first_existing(candidates.iter().cloned());
                let found = found.or_else(|| {
                    if module.starts_with('.') {
                        None
                    } else {
                        candidates.iter().find_map(|c| self.by_suffix(c, unit.path))
                    }
                });
                out.extend(found);
            }
            Language::Go => {
                for Package { name, directory: root, .. } in self.packages.iter().filter(|p| p.language == Language::Go)
                {
                    if let Some(rest) = module.strip_prefix(name.as_str())
                        && (rest.is_empty() || rest.starts_with('/'))
                        && let Some(package) = join(root, rest)
                    {
                        let in_package = |u: &SourceUnit| {
                            u.symbols.language == Language::Go
                                && directory(u.path) == package
                                && !u.path.ends_with("_test.go")
                        };
                        out.extend(self.files.iter().enumerate().filter(|(_, u)| in_package(u)).map(|(i, _)| i as u32));
                    }
                }
            }
            Language::Rust => {
                let mut paths = vec![module.to_string()];
                paths.extend(import.names.iter().map(|n| match module {
                    "" => n.name.to_string(),
                    _ => format!("{module}::{}", n.name),
                }));
                for path in paths.iter().rev() {
                    if let Some(target) = self.rust_module(unit.path, path) {
                        out.insert(target);
                        break;
                    }
                }
            }
            Language::C | Language::Cpp => {
                let near = join(dir, module).and_then(|p| self.by_path.get(p.as_str()).copied());
                if near.is_some() || !import.side_effect {
                    out.extend(near.or_else(|| self.by_suffix(module.trim_start_matches("../"), unit.path)));
                }
            }
            Language::Php => {
                let near = join(dir, module).and_then(|p| self.by_path.get(p.as_str()).copied());
                out.extend(near.or_else(|| self.by_suffix(module.trim_start_matches("./"), unit.path)));
            }
            Language::Lua => {
                let path = module.replace('.', "/");
                out.extend(self.by_suffix(&format!("{path}.lua"), unit.path));
                if out.is_empty() {
                    out.extend(self.by_suffix(&format!("{path}/init.lua"), unit.path));
                }
            }
            _ => {}
        }
        out.remove(&file);
        out.into_iter().collect()
    }

    /// Resolves `crate::a::b`, `self::m`, `super::m` and `other_crate::m` to a source file.
    fn rust_module(&self, from: &str, path: &str) -> Option<u32> {
        let dir = directory(from);
        let stem = from.rsplit('/').next()?.trim_end_matches(".rs");
        let is_root = matches!(stem, "mod" | "lib" | "main");
        let own_dir = if is_root { dir.to_string() } else { join(dir, stem)? };
        let mut segments = path.split("::").peekable();
        let mut found = None;
        let mut base = match segments.next()? {
            "crate" => {
                let mut root = dir;
                loop {
                    let probe = |f: &str| join(root, f).is_some_and(|p| self.by_path.contains_key(p.as_str()));
                    if probe("lib.rs") || probe("main.rs") {
                        break root.to_string();
                    }
                    if root.is_empty() {
                        return None;
                    }
                    root = directory(root);
                }
            }
            "self" => own_dir,
            "super" => directory(&own_dir).to_string(),
            // `use index::Entry` next to `mod index;`
            name if self.rust_module(from, &format!("self::{name}")).is_some() => {
                return self.rust_module(from, &format!("self::{path}"));
            }
            name => {
                let package = self.packages.iter().find(|p| p.language == Language::Rust && p.name == name)?;
                let source = join(&package.directory, "src")?;
                // What is not a module of the other crate is an item that its root exports.
                found = Some(self.first_existing([join(&source, "lib.rs")?])?);
                source
            }
        };
        while segments.next_if_eq(&"super").is_some() {
            base = directory(&base).to_string();
        }
        for segment in segments {
            let next = join(&base, segment)?;
            match self.first_existing([format!("{next}.rs"), format!("{next}/mod.rs")]) {
                Some(file) => found = Some(file),
                None => break, // an item inside the module
            }
            base = next;
        }
        found
    }

    // ---- calls --------------------------------------------------------------------------

    /// Functions a call may reach. Empty when the target is outside of the project or unknown.
    /// `positional_only` is false when named arguments make the count unreliable.
    pub fn resolve_call(&self, caller: FunctionKey, callee: &Callee, argument_count: usize) -> Vec<FunctionKey> {
        let unit = &self.files[caller.file as usize];
        let family = Family::of(unit.symbols.language);
        let candidates = match callee {
            Callee::Local(function) => vec![FunctionKey { file: caller.file, function: *function }],
            Callee::Bare(name) => self.free_function(caller.file, name),
            Callee::Imported { module, name } => self.imported_function(caller.file, module, name),
            Callee::SelfMethod(name) => {
                let owner = self.owner_of(caller);
                let found = owner.map(|t| self.method(t, name, 0)).unwrap_or_default();
                // Kotlin and C++ methods can also call free functions.
                if found.is_empty() { self.free_function(caller.file, name) } else { found }
            }
            Callee::Method { ty, name } => {
                let mut found = Vec::new();
                for t in self.visible_types(caller.file, ty) {
                    found.extend(self.method(t, name, 0));
                }
                found
            }
            Callee::Constructor(ty) => {
                let types = self.visible_types(caller.file, ty);
                let constructors = types.into_iter().flat_map(|(file, t)| {
                    let symbols = self.files[file as usize].symbols;
                    let methods = symbols.types[t as usize].methods.iter().copied();
                    methods
                        .filter(|m| symbols.functions[*m as usize].kind == FunctionKind::Constructor)
                        .map(move |function| FunctionKey { file, function })
                });
                constructors.collect()
            }
            Callee::Unknown => Vec::new(),
        };
        let mut found = candidates;
        found.retain(|key| !self.function(*key).is_abstract);
        found.sort_unstable();
        found.dedup();
        // Overloads: prefer the ones that accept the arguments.
        if found.len() > 1 && family != Family::Ecma {
            let matching: Vec<_> =
                found.iter().copied().filter(|k| self.function(*k).accepts(argument_count)).collect();
            if !matching.is_empty() {
                found = matching;
            }
        }
        if found.len() > MAX_TARGETS { Vec::new() } else { found }
    }

    fn owner_of(&self, caller: FunctionKey) -> Option<TypeKey> {
        let symbols = self.files[caller.file as usize].symbols;
        if let Some(owner) = symbols.functions[caller.function as usize].owner {
            return Some((caller.file, owner));
        }
        // Closures belong to the closest method before them.
        let before = symbols.functions[..caller.function as usize].iter().rev();
        before.filter_map(|f| f.owner).next().map(|owner| (caller.file, owner))
    }

    fn free_function(&self, file: u32, name: &str) -> Vec<FunctionKey> {
        let unit = &self.files[file as usize];
        let family = Family::of(unit.symbols.language);
        let all = self.functions.get(&(family, name)).map(Vec::as_slice).unwrap_or_default();
        let local: Vec<_> = all.iter().copied().filter(|k| k.file == file).collect();
        if !local.is_empty() {
            return local;
        }
        let imported = |k: &&FunctionKey| {
            let imports = unit.symbols.imports.iter().enumerate();
            imports.filter(|(_, i)| i.wildcard).any(|(i, _)| self.imports[file as usize][i].contains(&k.file))
        };
        match unit.symbols.language {
            // One directory is one package.
            Language::Go => {
                let dir = directory(unit.path);
                all.iter().copied().filter(|k| directory(self.files[k.file as usize].path) == dir).collect()
            }
            Language::Kotlin => {
                let same = |k: &&FunctionKey| self.files[k.file as usize].symbols.namespace == unit.symbols.namespace;
                all.iter().filter(|k| same(k) || imported(k)).copied().collect()
            }
            // Linked globally: only a unique definition is unambiguous.
            Language::C | Language::Cpp | Language::Php | Language::Lua if all.len() == 1 => all.to_vec(),
            Language::Python => {
                let mut found: Vec<_> = all.iter().filter(imported).copied().collect();
                if found.is_empty() {
                    // `Foo()` constructs a class.
                    for (f, t) in self.visible_types(file, name) {
                        let symbols = self.files[f as usize].symbols;
                        let methods = symbols.types[t as usize].methods.iter().copied();
                        let init = methods.filter(|m| symbols.functions[*m as usize].kind == FunctionKind::Constructor);
                        found.extend(init.map(|function| FunctionKey { file: f, function }));
                    }
                }
                found
            }
            _ => all.iter().filter(imported).copied().collect(),
        }
    }

    fn imported_function(&self, file: u32, module: &str, name: &str) -> Vec<FunctionKey> {
        let symbols = self.files[file as usize].symbols;
        let mut targets: Vec<u32> = Vec::new();
        for (i, import) in symbols.imports.iter().enumerate() {
            let path = crate::normalize_path(&import.module);
            // `from pkg import mod; mod.f()` reaches `pkg.mod`.
            let matches = path == module.trim_start_matches('.')
                || import
                    .names
                    .iter()
                    .any(|n| module.trim_start_matches('.') == format!("{path}.{}", n.name).trim_start_matches('.'));
            if matches {
                targets.extend(&self.imports[file as usize][i]);
            }
        }
        if targets.is_empty() && symbols.language == Language::Rust {
            let path = module.replace('.', "::");
            let from = self.files[file as usize].path;
            targets.extend(self.rust_module(from, &path).or_else(|| self.rust_module(from, &format!("self::{path}"))));
        }
        let mut found = Vec::new();
        for target in targets {
            let symbols = self.files[target as usize].symbols;
            for (f, function) in symbols.functions.iter().enumerate() {
                let is_free = matches!(function.kind, FunctionKind::Function | FunctionKind::Lambda);
                if is_free && function.top_level && &*function.name == name {
                    found.push(FunctionKey { file: target, function: f as FunctionId });
                }
            }
            if found.is_empty() {
                for ty in symbols.types.iter().filter(|t| &*t.name == name) {
                    let init =
                        ty.methods.iter().filter(|m| symbols.functions[**m as usize].kind == FunctionKind::Constructor);
                    found.extend(init.map(|function| FunctionKey { file: target, function: *function }));
                }
            }
            // The root of a crate mostly exports what other files declare.
            let path = self.files[target as usize].path;
            if found.is_empty() && symbols.language == Language::Rust && path.ends_with("lib.rs") {
                let declared = self.functions.get(&(Family::Other(Language::Rust), name)).into_iter().flatten();
                let mut declared = declared.filter(|k| self.files[k.file as usize].path.starts_with(directory(path)));
                if let (Some(only), None) = (declared.next(), declared.next()) {
                    found.push(*only);
                }
            }
        }
        found
    }

    /// Declarations of a type name as seen from `file`: same file, then imports, then the
    /// same namespace, then anywhere if the name is unambiguous.
    fn visible_types(&self, file: u32, name: &str) -> Vec<TypeKey> {
        let unit = &self.files[file as usize];
        let family = Family::of(unit.symbols.language);
        // Undo `import { A as B }`.
        let renamed = unit.symbols.imports.iter().flat_map(|i| &i.names).find(|n| &*n.local == name);
        let name = renamed.map_or(name, |n| &n.name);
        let Some(all) = self.types.get(&(family, name)) else { return Vec::new() };
        let pick =
            |test: &dyn Fn(u32) -> bool| -> Vec<TypeKey> { all.iter().copied().filter(|(f, _)| test(*f)).collect() };
        let imported = &self.imports[file as usize];
        let namespace = &unit.symbols.namespace;
        let partial_types =
            matches!(family, Family::C | Family::Other(Language::Go | Language::Rust | Language::CSharp));
        if partial_types && all.len() <= MAX_TARGETS {
            // Methods of one type may be spread over several files.
            return all.clone();
        }
        for found in [
            pick(&|f| f == file),
            pick(&|f| imported.iter().any(|targets| targets.contains(&f))),
            pick(&|f| namespace.is_some() && self.files[f as usize].symbols.namespace == *namespace),
        ] {
            if !found.is_empty() {
                return found;
            }
        }
        if all.len() == 1 { all.clone() } else { Vec::new() }
    }

    /// Looks a method up in the type, its supertypes, and overriding subtypes.
    fn method(&self, (file, ty): TypeKey, name: &str, depth: u32) -> Vec<FunctionKey> {
        let symbols = self.files[file as usize].symbols;
        let decl = &symbols.types[ty as usize];
        let own = |(file, ty): TypeKey| {
            let symbols: &FileSymbols = self.files[file as usize].symbols;
            let methods = symbols.types[ty as usize].methods.iter().copied();
            methods
                .filter(move |m| &*symbols.functions[*m as usize].name == name)
                .map(move |function| FunctionKey { file, function })
        };
        let mut found: Vec<FunctionKey> = own((file, ty)).collect();
        if found.is_empty() && depth < 8 {
            for base in &decl.supertypes {
                for t in self.visible_types(file, base_type_name(base)) {
                    if t != (file, ty) {
                        found.extend(self.method(t, name, depth + 1));
                    }
                }
            }
        }
        // A call through an interface or base class can reach every override.
        if depth == 0 {
            let family = Family::of(symbols.language);
            for sub in self.subtypes.get(&(family, &*decl.name)).into_iter().flatten() {
                found.extend(own(*sub));
            }
        }
        found
    }

    // ---- dependencies -------------------------------------------------------------------

    /// Unit of the dependency graph: package for JVM, .NET and Go code, file otherwise.
    pub fn unit_name(&self, file: u32) -> String {
        let unit = &self.files[file as usize];
        match unit.symbols.language {
            Language::Java | Language::Kotlin | Language::CSharp => {
                unit.symbols.namespace.as_ref().map_or_else(|| "(default package)".into(), Name::to_string)
            }
            Language::Go => match directory(unit.path) {
                "" => ".".into(),
                dir => dir.into(),
            },
            _ => unit.path.to_string(),
        }
    }

    pub fn dependency_graph(&self) -> DependencyGraph {
        let mut nodes: BTreeMap<String, GraphNode> = BTreeMap::new();
        let mut edges: BTreeMap<(String, String), DependencyEdge> = BTreeMap::new();
        let mut external: BTreeMap<String, u32> = BTreeMap::new();
        for (i, unit) in self.files.iter().enumerate() {
            let file = i as u32;
            let from = self.unit_name(file);
            let node = nodes.entry(from.clone()).or_insert_with(|| GraphNode {
                name: from.clone(),
                language: unit.symbols.language,
                files: Vec::new(),
            });
            node.files.push(unit.path.to_string());
            for (n, import) in unit.symbols.imports.iter().enumerate() {
                let targets = &self.imports[i][n];
                if targets.is_empty() {
                    let name = external_name(unit.symbols.language, import);
                    if !name.is_empty() && !name.starts_with('.') {
                        *external.entry(name).or_default() += 1;
                    }
                    continue;
                }
                for target in targets {
                    let to = self.unit_name(*target);
                    if to == from {
                        continue;
                    }
                    let edge = edges.entry((from.clone(), to.clone())).or_insert_with(|| DependencyEdge {
                        from: from.clone(),
                        to,
                        weight: 0,
                        deferred: true,
                        file: unit.path.to_string(),
                        offset: import.span.start,
                    });
                    edge.weight += 1;
                    if edge.deferred && !import.deferred {
                        edge.deferred = false;
                        edge.file = unit.path.to_string();
                        edge.offset = import.span.start;
                    }
                }
            }
        }
        let nodes: Vec<GraphNode> = nodes.into_values().collect();
        let edges: Vec<DependencyEdge> = edges.into_values().collect();
        let cycles = cycles(&nodes, &edges);
        let external = external.into_iter().map(|(name, uses)| ExternalDependency { name, uses }).collect();
        DependencyGraph { nodes, edges, cycles, external }
    }
}

/// Package an external import belongs to, without the member that is used.
fn external_name(language: Language, import: &Import) -> String {
    let module = &*import.module;
    match language {
        Language::Rust => {
            let name = match module.split("::").next() {
                Some(first) if !first.is_empty() => first,
                _ => import.names.first().map_or("", |n| &n.name),
            };
            // `use Kind::*` names an enum, and paths of the own crate that lead nowhere are not external.
            let is_crate =
                name.starts_with(|c: char| c.is_ascii_lowercase()) && !matches!(name, "crate" | "self" | "super");
            if is_crate { name.to_string() } else { String::new() }
        }
        Language::Python => module.split('.').next().unwrap_or(module).to_string(),
        Language::JavaScript | Language::TypeScript => {
            let segments = if module.starts_with('@') { 2 } else { 1 };
            module.split('/').take(segments).collect::<Vec<_>>().join("/")
        }
        _ => module.to_string(),
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DependencyGraph {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<DependencyEdge>,
    /// Each cycle lists its members in order; the last one depends on the first.
    pub cycles: Vec<Vec<String>>,
    pub external: Vec<ExternalDependency>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphNode {
    pub name: String,
    pub language: Language,
    pub files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DependencyEdge {
    pub from: String,
    pub to: String,
    /// Number of imports behind the edge.
    pub weight: u32,
    /// All imports are type-only or happen inside functions.
    pub deferred: bool,
    /// First import that creates the dependency.
    pub file: String,
    pub offset: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalDependency {
    pub name: String,
    pub uses: u32,
}

/// Strongly connected components (Tarjan, iterative), each reduced to one shortest cycle
/// through its first member. Rust modules may refer to each other freely and are ignored.
fn cycles(nodes: &[GraphNode], edges: &[DependencyEdge]) -> Vec<Vec<String>> {
    let id: HashMap<&str, usize> = nodes.iter().enumerate().map(|(i, n)| (n.name.as_str(), i)).collect();
    let mut next: Vec<Vec<usize>> = vec![Vec::new(); nodes.len()];
    for edge in edges.iter().filter(|e| !e.deferred) {
        let (from, to) = (id[edge.from.as_str()], id[edge.to.as_str()]);
        if nodes[from].language != Language::Rust {
            next[from].push(to);
        }
    }

    const UNSEEN: usize = usize::MAX;
    let mut order = vec![UNSEEN; nodes.len()];
    let mut low = vec![0; nodes.len()];
    let mut on_stack = vec![false; nodes.len()];
    let (mut stack, mut counter, mut components) = (Vec::new(), 0, Vec::new());
    for start in 0..nodes.len() {
        if order[start] != UNSEEN {
            continue;
        }
        let mut work = vec![(start, 0)];
        while let Some((node, edge)) = work.pop() {
            if edge == 0 {
                order[node] = counter;
                low[node] = counter;
                counter += 1;
                stack.push(node);
                on_stack[node] = true;
            }
            if let Some(&target) = next[node].get(edge) {
                work.push((node, edge + 1));
                if order[target] == UNSEEN {
                    work.push((target, 0));
                } else if on_stack[target] {
                    low[node] = low[node].min(order[target]);
                }
                continue;
            }
            if let Some(&(parent, _)) = work.last() {
                low[parent] = low[parent].min(low[node]);
            }
            if low[node] == order[node] {
                let mut component = Vec::new();
                while let Some(member) = stack.pop() {
                    on_stack[member] = false;
                    component.push(member);
                    if member == node {
                        break;
                    }
                }
                if component.len() > 1 {
                    components.push(component);
                }
            }
        }
    }

    let mut result: Vec<Vec<String>> = components
        .into_iter()
        .map(|component| {
            let start = *component.iter().min().unwrap();
            let members: BTreeSet<usize> = component.into_iter().collect();
            shortest_cycle(start, &next, &members).into_iter().map(|n| nodes[n].name.clone()).collect()
        })
        .collect();
    result.sort();
    result
}

fn shortest_cycle(start: usize, next: &[Vec<usize>], members: &BTreeSet<usize>) -> Vec<usize> {
    let mut previous: HashMap<usize, usize> = HashMap::new();
    let mut queue = std::collections::VecDeque::from([start]);
    while let Some(node) = queue.pop_front() {
        for &target in next[node].iter().filter(|t| members.contains(t)) {
            if target == start {
                let mut path = vec![node];
                let mut current = node;
                while current != start {
                    current = previous[&current];
                    path.push(current);
                }
                path.reverse();
                return path;
            }
            if target != start && !previous.contains_key(&target) {
                previous.insert(target, node);
                queue.push_back(target);
            }
        }
    }
    members.iter().copied().collect()
}
