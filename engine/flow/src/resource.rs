//! Resource analysis: files, connections and heap memory that are not released on every
//! path, and memory that is used after it was freed.

use crate::cfg::{Cfg, Edge, Op};
use crate::solve::{ForwardAnalysis, solve_forward};
use codeforge_core::{Language, Name, Span};
use codeforge_ir::*;
use codeforge_semantic::Context;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leak {
    pub var: VarId,
    /// The call that opened the resource.
    pub span: Span,
    pub what: Name,
    /// Released on some paths only, as opposed to never.
    pub partial: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UseAfterFree {
    pub var: VarId,
    pub freed: Span,
    pub used: Span,
    pub double_free: bool,
}

struct Spec {
    /// Canonical path suffixes of calls that open a resource.
    opens: &'static [&'static str],
    /// Constructed types that own a resource.
    types: &'static [&'static str],
    /// Methods that release the receiver.
    methods: &'static [&'static str],
    /// Functions that release their first argument.
    functions: &'static [&'static str],
    /// Functions that use a resource without taking ownership of it.
    borrows: &'static [&'static str],
}

fn spec(language: Language) -> Option<Spec> {
    Some(match language {
        Language::Java | Language::Kotlin => Spec {
            opens: &[
                "DriverManager.getConnection",
                "Files.newInputStream",
                "Files.newOutputStream",
                "Files.newBufferedReader",
                "Files.newBufferedWriter",
                "Files.lines",
                "Files.walk",
                "FileChannel.open",
            ],
            types: &[
                "FileInputStream",
                "FileOutputStream",
                "FileReader",
                "FileWriter",
                "RandomAccessFile",
                "Socket",
                "ServerSocket",
                "ZipFile",
                "JarFile",
                "Scanner",
                "PrintWriter",
            ],
            methods: &["close", "shutdown", "disconnect", "use"],
            functions: &["closeQuietly", "close"],
            borrows: &["println", "print", "requireNonNull"],
        },
        Language::CSharp => Spec {
            opens: &["File.Open", "File.OpenRead", "File.OpenWrite", "File.OpenText", "File.Create", "File.CreateText"],
            types: &[
                "FileStream",
                "StreamReader",
                "StreamWriter",
                "SqlConnection",
                "TcpClient",
                "BinaryReader",
                "BinaryWriter",
            ],
            methods: &["Close", "Dispose", "DisposeAsync", "CloseAsync"],
            functions: &[],
            borrows: &["WriteLine", "Write"],
        },
        Language::Python => Spec {
            opens: &["open", "io.open", "os.fdopen", "socket.socket", "sqlite3.connect", "codecs.open", "gzip.open"],
            types: &[],
            methods: &["close", "__exit__", "detach"],
            functions: &["closing"],
            borrows: &[
                "print",
                "len",
                "str",
                "repr",
                "isinstance",
                "enumerate",
                "json.load",
                "json.dump",
                "pickle.load",
                "pickle.dump",
                "csv.reader",
                "csv.writer",
                "yaml.load",
                "yaml.safe_load",
                "yaml.dump",
            ],
        },
        Language::Go => Spec {
            opens: &[
                "os.Open",
                "os.Create",
                "os.OpenFile",
                "net.Dial",
                "net.Listen",
                "sql.Open",
                "net/http.Get",
                "net/http.Post",
                "database/sql.Open",
            ],
            types: &[],
            methods: &["Close", "Body.Close"],
            functions: &[],
            borrows: &[
                "io.Copy",
                "io.ReadAll",
                "ioutil.ReadAll",
                "bufio.NewScanner",
                "bufio.NewReader",
                "bufio.NewWriter",
                "fmt.Fprintf",
                "fmt.Fprintln",
                "fmt.Println",
                "len",
                "json.NewDecoder",
                "json.NewEncoder",
            ],
        },
        Language::C | Language::Cpp => Spec {
            opens: &[
                "fopen", "fdopen", "tmpfile", "popen", "opendir", "malloc", "calloc", "realloc", "strdup", "strndup",
            ],
            types: &[],
            methods: &[],
            functions: &["fclose", "pclose", "closedir", "free", "realloc", "delete"],
            borrows: &[
                "fread",
                "fwrite",
                "fgets",
                "fputs",
                "fprintf",
                "fscanf",
                "fgetc",
                "getc",
                "fputc",
                "putc",
                "feof",
                "ferror",
                "fseek",
                "ftell",
                "rewind",
                "fflush",
                "fileno",
                "getline",
                "readdir",
                "memset",
                "memcpy",
                "memmove",
                "memcmp",
                "strcpy",
                "strncpy",
                "strcat",
                "strncat",
                "strlen",
                "strcmp",
                "strncmp",
                "strcasecmp",
                "strchr",
                "strstr",
                "strtol",
                "atoi",
                "printf",
                "sprintf",
                "snprintf",
                "puts",
                "sizeof",
                "assert",
                "sscanf",
                "read",
                "write",
                "recv",
                "send",
                "fread_unlocked",
                "ungetc",
                "setvbuf",
                "perror",
                "toupper",
                "tolower",
                "strtok",
            ],
        },
        Language::Php => Spec {
            opens: &["fopen", "opendir", "popen", "fsockopen"],
            types: &[],
            methods: &[],
            functions: &["fclose", "closedir", "pclose"],
            borrows: &[
                "fread",
                "fwrite",
                "fgets",
                "fputs",
                "fgetcsv",
                "fputcsv",
                "feof",
                "fseek",
                "flock",
                "stream_get_contents",
                "is_resource",
                "fgetc",
                "ftell",
                "rewind",
                "readdir",
                "fscanf",
                "fflush",
                "filesize",
            ],
        },
        Language::Lua => Spec {
            opens: &["io.open", "io.popen"],
            types: &[],
            methods: &["close"],
            functions: &["io.close"],
            borrows: &["print", "assert", "type"],
        },
        _ => return None,
    })
}

#[derive(Debug, Clone, PartialEq)]
struct Open {
    span: Span,
    what: Name,
    /// Error variable assigned together with the resource (Go).
    error: Option<VarId>,
}

type State = BTreeMap<VarId, Open>;

struct LeakAnalysis<'c, 'm> {
    context: &'c Context<'m>,
    function: FunctionId,
    spec: Spec,
    released: BTreeSet<VarId>,
}

/// Resources opened into a local variable that are neither released nor handed over on some
/// path to the end of the function. Paths that end with an exception are not considered.
pub fn leaks(cfg: &Cfg, context: &Context, function: FunctionId) -> Vec<Leak> {
    let Some(spec) = spec(context.module.language) else { return Vec::new() };
    let mut analysis = LeakAnalysis { context, function, spec, released: BTreeSet::new() };
    // Ignore exceptional edges: they would report every file that is not closed in `finally`.
    let mut normal = Cfg { blocks: Vec::new(), entry: cfg.entry, exit: cfg.exit };
    for block in &cfg.blocks {
        normal.blocks.push(crate::cfg::Block {
            ops: block.ops.clone(),
            succs: block.succs.iter().copied().filter(|(_, e)| *e != Edge::Exception).collect(),
            after_noreturn: block.after_noreturn,
        });
    }
    let states = solve_forward(&normal, &mut analysis);
    let Some(Some(at_exit)) = states.get(cfg.exit) else { return Vec::new() };
    at_exit
        .iter()
        .map(|(var, open)| Leak {
            var: *var,
            span: open.span,
            what: open.what.clone(),
            partial: analysis.released.contains(var),
        })
        .collect()
}

impl LeakAnalysis<'_, '_> {
    /// Description of the resource if the expression opens one.
    fn opens(&self, expr: &Expr) -> Option<Name> {
        match &expr.kind {
            ExprKind::Call { callee, .. } => {
                let path = self.context.callee_path(callee, self.function)?;
                let matches = |open: &&str| {
                    path == **open || path.strip_suffix(*open).is_some_and(|p| p.ends_with('.') || p.ends_with('/'))
                };
                let bare = |open: &&str| open.contains('.') || !path.contains('.');
                self.spec.opens.iter().find(|o| bare(o) && matches(o)).map(|o| (*o).into())
            }
            ExprKind::New { ty, .. } => self.spec.types.iter().find(|t| **t == base_type_name(ty)).map(|t| (*t).into()),
            ExprKind::Cast { value, .. } => self.opens(value),
            _ => None,
        }
    }

    fn trackable(&self, var: VarId) -> bool {
        let variable = self.context.variable(var);
        variable.kind == VariableKind::Local && !variable.captured && !variable.escapes
    }

    fn open(&mut self, var: VarId, init: &Expr, error: Option<VarId>, state: &mut State) {
        state.remove(&var);
        if let (Some(what), true) = (self.opens(init), self.trackable(var)) {
            state.insert(var, Open { span: init.span, what, error });
        }
    }

    fn release(&mut self, expr: &Expr, state: &mut State) {
        let mut base = expr;
        while let ExprKind::Member { object, .. } | ExprKind::Cast { value: object, .. } = &base.kind {
            base = object;
        }
        if let ExprKind::Name(_, Some(var)) = base.kind {
            state.remove(&var);
            self.released.insert(var);
        }
    }

    /// The value leaves the control of this function: every variable in it is given up.
    fn escape(&mut self, expr: &Expr, state: &mut State) {
        visit::walk_expr(expr, &mut |e| {
            if let ExprKind::Name(_, Some(var)) = e.kind {
                state.remove(&var);
            }
        });
    }

    fn eval(&mut self, expr: &Expr, state: &mut State) {
        match &expr.kind {
            ExprKind::Call { callee, args } => {
                let path = callee.path().unwrap_or_default();
                let path = codeforge_semantic::normalize_path(&path);
                let name = path.rsplit('.').next().unwrap_or(&path).to_string();
                if let ExprKind::Member { object, .. } = &callee.kind {
                    if self.spec.methods.contains(&name.as_str()) {
                        self.release(object, state);
                    }
                    self.eval(object, state);
                }
                let listed =
                    |list: &[&str]| list.iter().any(|b| *b == name || path == *b || path.ends_with(&format!(".{b}")));
                if listed(self.spec.functions) {
                    if let Some(first) = args.first() {
                        self.release(&first.value, state);
                    }
                } else if !listed(self.spec.borrows) {
                    args.iter().for_each(|a| match &a.value.kind {
                        // `read(f.name)` uses a property, not the resource itself.
                        ExprKind::Member { .. } => {}
                        _ => self.escape(&a.value, state),
                    });
                }
                args.iter().for_each(|a| self.eval(&a.value, state));
            }
            // Wrappers such as `new BufferedReader(reader)` take ownership.
            ExprKind::New { args, .. } => args.iter().for_each(|a| self.escape(&a.value, state)),
            ExprKind::Assign { target, value, .. } => {
                self.eval(value, state);
                match &target.kind {
                    ExprKind::Name(_, Some(var)) => {
                        // An alias or a wrapper takes over.
                        if self.opens(value).is_none() {
                            self.alias(value, state);
                        }
                        self.open(*var, value, None, state);
                    }
                    _ => self.escape(value, state),
                }
            }
            ExprKind::Sequence(_) | ExprKind::Map(_) => self.escape(expr, state),
            ExprKind::Conditional { cond, then, otherwise } => {
                self.eval(cond, state);
                self.escape(then, state);
                self.escape(otherwise, state);
            }
            _ => visit::children(expr, &mut |child| self.eval(child, state)),
        }
    }

    fn alias(&mut self, value: &Expr, state: &mut State) {
        if matches!(value.kind, ExprKind::Name(..) | ExprKind::Cast { .. } | ExprKind::Conditional { .. }) {
            self.escape(value, state);
        }
    }
}

impl<'a> ForwardAnalysis<'a> for LeakAnalysis<'_, '_> {
    type State = State;

    fn entry(&mut self) -> State {
        State::new()
    }

    fn transfer(&mut self, op: &Op<'a>, _span: Span, state: &mut State) {
        match op {
            Op::Let { bindings, init: Some(init), managed, .. } => {
                self.eval(init, state);
                if *managed {
                    // `with f:` and `with closing(f):` release existing resources too.
                    self.escape(init, state);
                    return;
                }
                if self.opens(init).is_none() {
                    self.alias(init, state);
                }
                if let Some(var) = bindings.first().and_then(|b| b.var) {
                    let error = bindings.get(1).and_then(|b| b.var);
                    self.open(var, init, error, state);
                }
            }
            Op::Eval(e) | Op::BlockValue { value: e, .. } => self.eval(e, state),
            Op::Defer(e) => {
                self.eval(e, state);
                // `defer func() { f.Close() }()` captures the variable, which is not tracked.
                self.escape(e, state);
            }
            Op::Throw(_) => state.clear(),
            Op::Return(Some(e)) => {
                self.eval(e, state);
                // Returning `f.read()` does not hand over `f`.
                match &e.kind {
                    ExprKind::Call { .. } | ExprKind::Binary { .. } | ExprKind::Unary { .. } => {}
                    _ => self.escape(e, state),
                }
            }
            _ => {}
        }
    }

    fn refine(&mut self, cond: &'a Expr, edge: Edge, state: &mut State) {
        let holds = edge == Edge::True;
        match &cond.kind {
            ExprKind::Unary { op: UnaryOp::Not, operand } => {
                self.refine(operand, if holds { Edge::False } else { Edge::True }, state);
            }
            ExprKind::Binary { op: BinaryOp::Or, left, right } if !holds => {
                self.refine(left, edge, state);
                self.refine(right, edge, state);
            }
            // `if (!f || ...) return`: at least one operand holds; assume it is the check.
            ExprKind::Binary { op: BinaryOp::Or, left, right } => {
                self.refine(left, edge, state);
                self.refine(right, edge, state);
            }
            // `if (f)`: nothing was opened on the false branch.
            ExprKind::Name(_, Some(var)) if !holds => {
                state.remove(var);
            }
            ExprKind::Assign { target, .. } if !holds => self.refine(target, edge, state),
            ExprKind::Binary { op, left, right } => {
                let is_null = |e: &Expr| matches!(e.kind, ExprKind::Literal(Literal::Null | Literal::Num(_)));
                let (value, other) = if is_null(right) { (left, right) } else { (right, left) };
                if !is_null(other) {
                    // `if (f != stdin) fclose(f)`: whether `f` has to be closed depends on this.
                    if matches!(op, BinaryOp::Eq | BinaryOp::Ne | BinaryOp::Identical | BinaryOp::NotIdentical) {
                        for side in [left, right] {
                            if let ExprKind::Name(_, Some(var)) = side.kind {
                                state.remove(&var);
                            }
                        }
                    }
                    return;
                }
                let mut value = &**value;
                if let ExprKind::Assign { target, .. } = &value.kind {
                    value = target;
                }
                let ExprKind::Name(_, Some(var)) = value.kind else { return };
                let is_empty = match op {
                    BinaryOp::Eq | BinaryOp::Identical => holds,
                    BinaryOp::Ne | BinaryOp::NotIdentical => !holds,
                    _ => return,
                };
                if is_empty {
                    state.remove(&var);
                } else {
                    // `err != nil`: the resource was not opened.
                    state.retain(|_, open| open.error != Some(var));
                }
            }
            _ => {}
        }
    }

    fn join(&mut self, into: &mut State, from: &State) -> bool {
        let mut changed = false;
        for (var, open) in from {
            if !into.contains_key(var) {
                into.insert(*var, open.clone());
                changed = true;
            }
        }
        changed
    }
}

// ---- use after free -----------------------------------------------------------------------

struct FreeAnalysis<'c, 'm> {
    context: &'c Context<'m>,
    found: Vec<UseAfterFree>,
}

/// Uses of a pointer after `free` or `delete` on every path that leads there.
pub fn use_after_free(cfg: &Cfg, context: &Context) -> Vec<UseAfterFree> {
    if !matches!(context.module.language, Language::C | Language::Cpp) {
        return Vec::new();
    }
    let mut analysis = FreeAnalysis { context, found: Vec::new() };
    let states = solve_forward(cfg, &mut analysis);
    // Intermediate states over-approximate; report from the final ones only.
    analysis.found.clear();
    for (block, state) in cfg.blocks.iter().zip(states) {
        if let Some(mut state) = state {
            block.ops.iter().for_each(|(op, span)| analysis.transfer(op, *span, &mut state));
        }
    }
    analysis.found.sort_by_key(|f| (f.used, f.freed));
    analysis.found.dedup();
    analysis.found
}

impl FreeAnalysis<'_, '_> {
    fn eval(&mut self, expr: &Expr, state: &mut BTreeMap<VarId, Span>) {
        match &expr.kind {
            ExprKind::Call { callee, args } => {
                let is_free = callee.as_name().is_some_and(|n| matches!(&**n, "free" | "delete"));
                if let (true, Some(ExprKind::Name(_, Some(var)))) = (is_free, args.first().map(|a| &a.value.kind)) {
                    if let Some(freed) = state.get(var) {
                        self.found.push(UseAfterFree { var: *var, freed: *freed, used: expr.span, double_free: true });
                    }
                    let variable = self.context.variable(*var);
                    if !variable.captured && variable.kind != VariableKind::Global {
                        state.insert(*var, expr.span);
                    }
                    return;
                }
                visit::children(expr, &mut |child| self.eval(child, state));
            }
            ExprKind::Name(_, Some(var)) => {
                if let Some(freed) = state.get(var) {
                    self.found.push(UseAfterFree { var: *var, freed: *freed, used: expr.span, double_free: false });
                }
            }
            ExprKind::Assign { target, value, op: None } => {
                self.eval(value, state);
                match &target.kind {
                    ExprKind::Name(_, Some(var)) => {
                        state.remove(var);
                    }
                    _ => self.eval(target, state),
                }
            }
            // `&p` may be used to give it a new value.
            ExprKind::Unary { op: UnaryOp::AddressOf, operand } => {
                if let ExprKind::Name(_, Some(var)) = operand.kind {
                    state.remove(&var);
                } else {
                    self.eval(operand, state);
                }
            }
            // Comparing the stale pointer value is harmless in practice.
            ExprKind::Binary { op, left, right } if op.is_comparison() => {
                for side in [left, right] {
                    if !matches!(side.kind, ExprKind::Name(..)) {
                        self.eval(side, state);
                    }
                }
            }
            _ => visit::children(expr, &mut |child| self.eval(child, state)),
        }
    }
}

impl<'a> ForwardAnalysis<'a> for FreeAnalysis<'_, '_> {
    type State = BTreeMap<VarId, Span>;

    fn entry(&mut self) -> Self::State {
        BTreeMap::new()
    }

    fn transfer(&mut self, op: &Op<'a>, _span: Span, state: &mut Self::State) {
        match op {
            Op::Let { bindings, init, .. } => {
                if let Some(init) = init {
                    self.eval(init, state);
                }
                bindings.iter().filter_map(|b| b.var).for_each(|v| {
                    state.remove(&v);
                });
            }
            Op::Eval(e) | Op::Return(Some(e)) | Op::Throw(Some(e)) | Op::Defer(e) | Op::BlockValue { value: e, .. } => {
                self.eval(e, state);
            }
            _ => {}
        }
    }

    /// Freed on all paths, not just on one.
    fn join(&mut self, into: &mut Self::State, from: &Self::State) -> bool {
        let before = into.len();
        into.retain(|var, _| from.contains_key(var));
        into.len() != before
    }
}
