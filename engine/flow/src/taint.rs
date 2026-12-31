//! Flow-sensitive taint propagation inside one function.
//!
//! The analysis does not know whether a parameter or the result of a call is dangerous.
//! It treats them as symbolic [`Origin`]s and records where each origin ends up. The
//! resulting [`FunctionFacts`] are independent of other files, which makes them cacheable;
//! [`crate::interproc`] connects them.

use crate::bitset::BitSet;
use crate::cfg::{BlockId, Cfg, Edge, Op};
use crate::liveness::live_in;
use crate::solve::{ForwardAnalysis, solve_forward};
use codeforge_core::{Language, Name, Span};
use codeforge_ir::*;
use codeforge_semantic::{Callee, Context};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

/// One bit per taint rule. A set bit means the value is harmless for that rule.
pub type RuleMask = u128;
pub const SAFE_FOR_ALL: RuleMask = RuleMask::MAX;
pub const MAX_TAINT_RULES: usize = 128;
/// Steps kept per flow for the evidence trail.
const MAX_STEPS: usize = 6;

/// Where a tainted value comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceKind {
    /// Controlled by a remote party, e.g. an HTTP parameter.
    Remote,
    /// Controlled by whoever makes a browser open the page: its URL, messages to the window.
    Browser,
    /// Controlled by whoever runs the program: arguments, environment, files, stdin.
    Local,
}

/// A call as seen by the rule matchers.
pub struct CallView<'c> {
    /// Path as written, `.`-separated.
    pub raw: &'c str,
    /// Path with imports, types and origins expanded.
    pub canonical: &'c str,
    pub args: &'c [Arg],
    pub function: FunctionId,
    pub context: &'c Context<'c>,
}

pub struct SourceHit {
    pub kind: SourceKind,
    pub label: Name,
    /// Tainted arguments (`fgets(buffer, ...)`). Empty means that the result is tainted.
    pub arguments: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SinkHit {
    pub rule: u16,
    /// Dangerous argument positions. Empty means every argument.
    pub arguments: Vec<usize>,
    /// Dangerous named arguments.
    pub names: Vec<Name>,
    pub receiver: bool,
}

/// Knowledge about sources, sinks and sanitizers, supplied by the rule packs.
pub trait TaintModel: Sync {
    fn call_source(&self, call: &CallView) -> Option<SourceHit>;
    fn value_source(&self, raw: &str, canonical: &str) -> Option<(SourceKind, Name)>;
    fn parameter_source(&self, function: &Function, param: &Param) -> Option<(SourceKind, Name)>;
    fn call_sinks(&self, call: &CallView) -> Vec<SinkHit>;
    /// Rules violated when a tainted value is assigned to this path.
    fn assignment_sinks(&self, raw: &str, canonical: &str) -> Vec<u16>;
    /// Rules for which the result of the call is safe.
    fn sanitizer(&self, call: &CallView) -> RuleMask;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Origin {
    Source(u32),
    /// Position among the parameters without the receiver.
    Param(u32),
    Receiver,
    /// Variable shared between functions of the file.
    Shared(VarId),
    /// Index into [`FunctionFacts::fields`].
    Field(u32),
    /// Result of a call site. Last, because `MAX_ORIGINS` drops from the end.
    Call(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Target {
    Sink(u32),
    Return,
    Arg(u32, ArgRef),
    Shared(VarId),
    Field(u32),
    /// Parameters of a callback passed to a call that is not part of the project.
    Callback(FunctionId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ArgRef {
    Receiver,
    Position(u32),
    /// Index into [`CallSite::names`].
    Named(u32),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowEdge {
    pub from: Origin,
    pub to: Target,
    pub safe_for: RuleMask,
    /// Assignments the value passes on its way.
    pub steps: Vec<Span>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallSite {
    pub callee: Callee,
    pub name: Name,
    pub argument_count: u32,
    pub names: Vec<Name>,
    pub span: Span,
    /// If the target is unknown: does the result depend on the arguments?
    pub propagates: bool,
    pub safe_for: RuleMask,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceFact {
    pub kind: SourceKind,
    pub label: Name,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SinkFact {
    pub rule: u16,
    pub span: Span,
    /// Called function or assigned property.
    pub label: Name,
}

/// Value flow of one function, closed over its own parameters and calls.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FunctionFacts {
    pub sources: Vec<SourceFact>,
    pub sinks: Vec<SinkFact>,
    pub calls: Vec<CallSite>,
    pub fields: Vec<(TypeId, Name)>,
    pub edges: Vec<FlowEdge>,
}

impl FunctionFacts {
    pub fn is_empty(&self) -> bool {
        self.edges.is_empty() && self.calls.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq)]
struct Info {
    safe_for: RuleMask,
    steps: Vec<Span>,
}

type Taint = BTreeMap<Origin, Info>;

/// Origins kept per value. Hand-written code stays far below; in machine-made dispatch loops
/// every register depends on thousands of calls, which made the analysis quadratic.
/// shortcut: the first ones in `Origin` order win, so sources are never dropped for calls;
/// raise the limit if real flows go missing.
const MAX_ORIGINS: usize = 96;

fn lookup(state: &State, place: &Place) -> Option<Taint> {
    state.get(place).map(|t| (**t).clone())
}

/// Whether merging `from` would change nothing.
fn covers(into: &Taint, from: &Taint) -> bool {
    from.iter().all(|(origin, info)| match into.get(origin) {
        Some(old) => old.safe_for & info.safe_for == old.safe_for,
        None => is_full(into, origin),
    })
}

/// `origin` comes after everything that is kept.
fn is_full(taint: &Taint, origin: &Origin) -> bool {
    taint.len() >= MAX_ORIGINS && taint.last_key_value().is_some_and(|(last, _)| last < origin)
}

fn merge(into: &mut Taint, from: &Taint) -> bool {
    let mut changed = false;
    for (origin, info) in from {
        // Both are sorted: nothing that follows is kept either.
        if is_full(into, origin) {
            break;
        }
        match into.get_mut(origin) {
            Some(existing) => {
                let mask = existing.safe_for & info.safe_for;
                if mask != existing.safe_for {
                    existing.safe_for = mask;
                    // Show the path that skips the sanitizer.
                    existing.steps = info.steps.clone();
                    changed = true;
                }
            }
            None => {
                into.insert(*origin, info.clone());
                if into.len() > MAX_ORIGINS {
                    into.pop_last();
                }
                changed = true;
            }
        }
    }
    changed
}

/// Storage location tracked by the analysis.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Place {
    Var(VarId),
    /// `variable.member`
    Member(VarId, Name),
    /// `this.member`, once it has been written in this function.
    Own(Name),
    /// Result of a block expression, by span.
    Block(Span),
}

/// Shared values make copying and comparing states cheap: most places do not change in a block.
type State = BTreeMap<Place, Rc<Taint>>;

struct Analysis<'a, 'c> {
    context: &'c Context<'a>,
    model: &'c dyn TaintModel,
    function: FunctionId,
    owner: Option<TypeId>,
    facts: FunctionFacts,
    edges: BTreeMap<(Origin, Target), Info>,
    call_ids: HashMap<Span, u32>,
    source_ids: HashMap<Span, u32>,
    sink_ids: HashMap<(u16, Span), u32>,
    /// Resolved views per call: raw path, canonical path.
    paths: HashMap<Span, (String, String)>,
    /// Variables read from the start of each block on.
    live: Vec<BitSet>,
}

pub fn analyze(cfg: &Cfg, context: &Context, model: &dyn TaintModel, function: FunctionId) -> FunctionFacts {
    let mut analysis = Analysis {
        context,
        model,
        function,
        owner: context.owner(function),
        facts: FunctionFacts::default(),
        edges: BTreeMap::new(),
        call_ids: HashMap::new(),
        source_ids: HashMap::new(),
        sink_ids: HashMap::new(),
        paths: HashMap::new(),
        live: live_in(cfg, context.module),
    };
    solve_forward(cfg, &mut analysis);
    let mut facts = analysis.facts;
    facts.edges = analysis
        .edges
        .into_iter()
        .map(|((from, to), info)| FlowEdge { from, to, safe_for: info.safe_for, steps: info.steps })
        .collect();
    facts
}

/// Methods whose result says something about their input without containing it.
const OPAQUE_RESULTS: &[&str] = &[
    "length",
    "size",
    "len",
    "count",
    "isEmpty",
    "is_empty",
    "isBlank",
    "equals",
    "equalsIgnoreCase",
    "contains",
    "includes",
    "startsWith",
    "endsWith",
    "starts_with",
    "ends_with",
    "startswith",
    "endswith",
    "indexOf",
    "lastIndexOf",
    "find_index",
    "hashCode",
    "compareTo",
    "has",
    "containsKey",
    "strlen",
    "strcmp",
    "strncmp",
    "strcasecmp",
    "sizeof",
    "isdigit",
    "isnumeric",
    "is_numeric",
    "is_null",
    "isset",
    "empty",
    "in_array",
    "isinstance",
    "typeof",
    "exists",
    "hasOwnProperty",
    "test",
    "matches",
    "Contains",
    "StartsWith",
    "EndsWith",
    "HasPrefix",
    "HasSuffix",
    "Equals",
    "IsNullOrEmpty",
    "IsNullOrWhiteSpace",
    "Len",
    "Index",
    "is_some",
    "is_none",
    "is_ok",
    "is_err",
    "ord",
    "bool",
    "Boolean",
];

/// Conversions after which no attacker-controlled text is left.
const NUMERIC_CONVERSIONS: &[&str] = &[
    "parseInt",
    "parseFloat",
    "parseLong",
    "parseDouble",
    "parseShort",
    "parseBoolean",
    "Number",
    "int",
    "float",
    "intval",
    "floatval",
    "boolval",
    "atoi",
    "atol",
    "atof",
    "strtol",
    "strtoul",
    "Atoi",
    "ParseInt",
    "ParseFloat",
    "ParseBool",
    "ParseUint",
    "TryParse",
    "toInt",
    "toLong",
    "toDouble",
    "toIntOrNull",
    "toLongOrNull",
    "tonumber",
    "ToInt32",
    "ToInt64",
    "UUID",
    "fromString",
    "decimal",
    "Decimal",
];

/// Methods that store their arguments in the receiver.
const MUTATORS: &[&str] = &[
    "add",
    "append",
    "push",
    "put",
    "insert",
    "addAll",
    "putAll",
    "extend",
    "update",
    "write",
    "offer",
    "unshift",
    "set",
    "push_back",
    "emplace_back",
    "push_str",
    "Append",
    "AppendLine",
    "AppendFormat",
    "Add",
    "AddRange",
    "Insert",
    "Push",
    "Enqueue",
    "WriteString",
    "concat",
    "addElement",
    "setdefault",
    "print",
    "println",
];

/// C functions that copy from the remaining arguments into the first one.
const COPIES_TO_FIRST: &[&str] = &[
    "strcpy",
    "strncpy",
    "strcat",
    "strncat",
    "strlcpy",
    "strlcat",
    "memcpy",
    "memmove",
    "sprintf",
    "snprintf",
    "vsprintf",
    "vsnprintf",
    "stpcpy",
    "wcscpy",
    "wcscat",
    "bcopy",
];

const NUMERIC_TYPES: &[&str] = &[
    "int", "long", "short", "byte", "float", "double", "bool", "boolean", "integer", "Int", "Long", "Double", "Float",
    "Integer", "Boolean", "number", "u8", "u16", "u32", "u64", "usize", "i8", "i16", "i32", "i64", "isize", "f32",
    "f64", "decimal", "size_t", "unsigned", "uint", "Guid", "UUID",
];

/// Tests that establish that a value is one of a known set or has a known shape.
const VALIDATORS: &[&str] = &[
    "contains",
    "includes",
    "has",
    "containsKey",
    "in_array",
    "array_key_exists",
    "isdigit",
    "isnumeric",
    "is_numeric",
    "isalnum",
    "isalpha",
    "isdecimal",
    "ctype_digit",
    "ctype_alnum",
    "matches",
    "fullmatch",
    "test",
    "Contains",
    "ContainsKey",
    "MatchString",
    "IsMatch",
    "is_match",
    "equals",
    "Equals",
    "equalsIgnoreCase",
    "is_int",
    "isInteger",
    "isUUID",
    "is_relative_to",
];

impl<'a> Analysis<'a, '_> {
    fn record(&mut self, taint: &Taint, target: Target) {
        for (from, info) in taint.iter().filter(|(_, i)| i.safe_for != SAFE_FOR_ALL) {
            match self.edges.get_mut(&(*from, target)) {
                Some(existing) => {
                    let mask = existing.safe_for & info.safe_for;
                    if mask != existing.safe_for {
                        *existing = Info { safe_for: mask, steps: info.steps.clone() };
                    }
                }
                None => {
                    self.edges.insert((*from, target), info.clone());
                }
            }
        }
    }

    fn origin(origin: Origin) -> Taint {
        Taint::from([(origin, Info { safe_for: 0, steps: Vec::new() })])
    }

    fn source(&mut self, kind: SourceKind, label: Name, span: Span) -> Taint {
        let next = self.facts.sources.len() as u32;
        let id = *self.source_ids.entry(span).or_insert(next);
        if id == next {
            self.facts.sources.push(SourceFact { kind, label, span });
        }
        Self::origin(Origin::Source(id))
    }

    fn sink(&mut self, rule: u16, label: Name, span: Span) -> Target {
        let next = self.facts.sinks.len() as u32;
        let id = *self.sink_ids.entry((rule, span)).or_insert(next);
        if id == next {
            self.facts.sinks.push(SinkFact { rule, span, label });
        }
        Target::Sink(id)
    }

    fn field(&mut self, name: &Name) -> Option<u32> {
        let key = (self.owner?, name.clone());
        let position = self.facts.fields.iter().position(|f| *f == key);
        Some(position.unwrap_or_else(|| {
            self.facts.fields.push(key);
            self.facts.fields.len() - 1
        }) as u32)
    }

    fn is_shared(&self, var: VarId) -> bool {
        let variable = self.context.variable(var);
        variable.kind != VariableKind::Import && (variable.captured || variable.kind == VariableKind::Global)
    }

    fn read_var(&mut self, var: VarId, state: &State) -> Taint {
        let mut out = lookup(state, &Place::Var(var)).unwrap_or_default();
        // An object carries the taint of its members.
        let members = (Place::Member(var, "".into()), Place::Var(var + 1));
        for (place, taint) in state.range(members.0..) {
            match place {
                Place::Member(v, _) if *v == var => {
                    merge(&mut out, taint);
                }
                Place::Member(..) => break,
                _ => {}
            }
        }
        if self.is_shared(var) && self.context.variable(var).function != self.function {
            merge(&mut out, &Self::origin(Origin::Shared(var)));
        }
        out
    }

    fn with_step(mut taint: Taint, step: Span) -> Taint {
        for info in taint.values_mut() {
            if info.steps.len() < MAX_STEPS && info.steps.last() != Some(&step) {
                info.steps.push(step);
            }
        }
        taint
    }

    fn write_var(&mut self, var: VarId, taint: Taint, step: Span, weak: bool, state: &mut State) {
        let taint = Self::with_step(taint, step);
        // One tainted entry of a global registry or cache says little about all others.
        let is_registry_entry = weak && self.context.variable(var).kind == VariableKind::Global;
        if self.is_shared(var) && !is_registry_entry {
            self.record(&taint, Target::Shared(var));
        }
        if !weak {
            state.retain(|place, _| !matches!(place, Place::Member(v, _) if *v == var));
            state.remove(&Place::Var(var));
        }
        if !taint.is_empty() {
            merge(Rc::make_mut(state.entry(Place::Var(var)).or_default()), &taint);
        }
    }

    fn assign(&mut self, target: &'a Expr, taint: Taint, weak: bool, state: &mut State) {
        match &target.kind {
            ExprKind::Name(_, Some(var)) => self.write_var(*var, taint, target.span, weak, state),
            ExprKind::Name(_, None) => self.assignment_sinks(target, &taint),
            ExprKind::Member { object, property } => {
                self.assignment_sinks(target, &taint);
                let taint = Self::with_step(taint, target.span);
                if self.context.is_self(object) {
                    if let Some(field) = self.field(property) {
                        self.record(&taint, Target::Field(field));
                    }
                    state.insert(Place::Own(property.clone()), Rc::new(taint));
                } else if let ExprKind::Name(_, Some(var)) = object.kind {
                    if self.is_shared(var) {
                        self.record(&taint, Target::Shared(var));
                    }
                    state.insert(Place::Member(var, property.clone()), Rc::new(taint));
                } else if !taint.is_empty() {
                    self.taint_base(object, taint, state);
                }
            }
            ExprKind::Index { object, index } => {
                self.eval(index, state);
                self.assignment_sinks(target, &taint);
                self.taint_base(object, taint, state);
            }
            ExprKind::Unary { operand, .. } => self.taint_base(operand, taint, state),
            ExprKind::Sequence(items) | ExprKind::Other(items) => {
                items.iter().for_each(|i| self.assign(i, taint.clone(), weak, state));
            }
            ExprKind::Map(entries) => entries.iter().for_each(|(_, v)| self.assign(v, taint.clone(), weak, state)),
            _ => {}
        }
    }

    fn assignment_sinks(&mut self, target: &'a Expr, taint: &Taint) {
        if taint.is_empty() {
            return;
        }
        let Some(raw) = target.path() else { return };
        let canonical = self.context.callee_path(target, self.function).unwrap_or_else(|| raw.clone());
        for rule in self.model.assignment_sinks(&raw, &canonical) {
            let label = raw.rsplit('.').next().unwrap_or(&raw).into();
            let sink = self.sink(rule, label, target.span);
            self.record(taint, sink);
        }
    }

    /// Adds taint to the variable or field at the root of an access chain.
    fn taint_base(&mut self, expr: &'a Expr, taint: Taint, state: &mut State) {
        if taint.is_empty() {
            return;
        }
        match &expr.kind {
            ExprKind::Name(_, Some(var)) if self.context.variable(*var).kind != VariableKind::Import => {
                self.write_var(*var, taint, expr.span, true, state);
            }
            ExprKind::Member { object, property } if self.context.is_self(object) => {
                if let Some(field) = self.field(property) {
                    self.record(&taint, Target::Field(field));
                }
                merge(Rc::make_mut(state.entry(Place::Own(property.clone())).or_default()), &taint);
            }
            ExprKind::Member { object, .. } | ExprKind::Index { object, .. } => self.taint_base(object, taint, state),
            ExprKind::Call { callee, .. } => {
                if let ExprKind::Member { object, .. } = &callee.kind {
                    self.taint_base(object, taint, state);
                }
            }
            ExprKind::Unary { operand, .. } | ExprKind::Cast { value: operand, .. } => {
                self.taint_base(operand, taint, state)
            }
            _ => {}
        }
    }

    fn bind(&mut self, bindings: &[Binding], taint: &Taint, state: &mut State) {
        for binding in bindings {
            if let Some(var) = binding.var {
                self.write_var(var, taint.clone(), binding.span, false, state);
            }
        }
    }

    fn eval_all(&mut self, items: &'a [Expr], state: &mut State) -> Taint {
        let mut out = Taint::new();
        for item in items {
            let taint = self.eval(item, state);
            merge(&mut out, &taint);
        }
        out
    }

    fn value_source(&mut self, expr: &'a Expr) -> Option<Taint> {
        let raw = expr.path()?;
        let canonical = match &expr.kind {
            ExprKind::Member { .. } => self.context.callee_path(expr, self.function),
            _ => self.context.canonical(expr, self.function),
        };
        let raw = codeforge_semantic::normalize_path(&raw);
        let (kind, label) = self.model.value_source(&raw, canonical.as_deref().unwrap_or(&raw))?;
        Some(self.source(kind, label, expr.span))
    }

    fn eval(&mut self, expr: &'a Expr, state: &mut State) -> Taint {
        match &expr.kind {
            ExprKind::Literal(_) => Taint::new(),
            ExprKind::Lambda(_) => Taint::new(),
            ExprKind::This => Self::origin(Origin::Receiver),
            ExprKind::Name(_, var) => {
                if let Some(taint) = var.is_none().then(|| self.value_source(expr)).flatten() {
                    return taint;
                }
                match var {
                    Some(var) if self.context.variable(*var).kind == VariableKind::Receiver => {
                        Self::origin(Origin::Receiver)
                    }
                    Some(var) => self.read_var(*var, state),
                    None => Taint::new(),
                }
            }
            ExprKind::Template(items) | ExprKind::Sequence(items) | ExprKind::Other(items) => {
                self.eval_all(items, state)
            }
            ExprKind::Member { object, property } => {
                if let Some(taint) = self.value_source(expr) {
                    self.eval(object, state);
                    return taint;
                }
                if self.context.is_self(object) {
                    if let Some(taint) = state.get(&Place::Own(property.clone())) {
                        return (**taint).clone();
                    }
                    return self.field(property).map(|f| Self::origin(Origin::Field(f))).unwrap_or_default();
                }
                if let ExprKind::Name(_, Some(var)) = object.kind {
                    if self.context.variable(var).kind == VariableKind::Import {
                        return Taint::new();
                    }
                    let mut out = lookup(state, &Place::Member(var, property.clone()));
                    if out.is_none() || !matches!(self.context.variable(var).kind, VariableKind::Local) {
                        let whole = lookup(state, &Place::Var(var)).unwrap_or_default();
                        merge(out.get_or_insert_default(), &whole);
                    }
                    let mut out = out.unwrap_or_default();
                    if self.is_shared(var) && self.context.variable(var).function != self.function {
                        merge(&mut out, &Self::origin(Origin::Shared(var)));
                    }
                    return if OPAQUE_RESULTS.contains(&&**property) { Taint::new() } else { out };
                }
                let taint = self.eval(object, state);
                if OPAQUE_RESULTS.contains(&&**property) { Taint::new() } else { taint }
            }
            ExprKind::Index { object, index } => {
                self.eval(index, state);
                if let Some(taint) = self.value_source(expr) {
                    return taint;
                }
                self.eval(object, state)
            }
            ExprKind::Binary { op, left, right } => {
                let mut out = self.eval(left, state);
                let right = self.eval(right, state);
                if op.is_comparison() {
                    return Taint::new();
                }
                merge(&mut out, &right);
                out
            }
            ExprKind::Unary { op, operand } => {
                let taint = self.eval(operand, state);
                if matches!(op, UnaryOp::Not | UnaryOp::Neg) { Taint::new() } else { taint }
            }
            ExprKind::Assign { target, op, value } => {
                let mut taint = self.eval(value, state);
                if op.is_some() {
                    let old = self.eval(target, state);
                    merge(&mut taint, &old);
                }
                // `a, b = f(x), y` assigns element by element.
                if let (ExprKind::Sequence(targets), ExprKind::Sequence(values)) = (&target.kind, &value.kind)
                    && targets.len() == values.len()
                {
                    let taints: Vec<Taint> = values.iter().map(|v| self.eval(v, state)).collect();
                    targets.iter().zip(taints).for_each(|(t, taint)| self.assign(t, taint, false, state));
                    return taint;
                }
                self.assign(target, taint.clone(), false, state);
                taint
            }
            ExprKind::Bind { bindings, value, .. } => {
                let taint = self.eval(value, state);
                self.bind(bindings, &taint, state);
                taint
            }
            ExprKind::Conditional { cond, then, otherwise } => {
                self.eval(cond, state);
                let mut when_true = state.clone();
                self.refine(cond, Edge::True, &mut when_true);
                let mut out = self.eval(then, &mut when_true);
                let mut when_false = state.clone();
                self.refine(cond, Edge::False, &mut when_false);
                let otherwise = self.eval(otherwise, &mut when_false);
                merge(&mut out, &otherwise);
                *state = when_true;
                self.join(state, &when_false);
                out
            }
            ExprKind::Map(entries) => {
                let mut out = Taint::new();
                for (key, value) in entries {
                    self.eval(key, state);
                    let taint = self.eval(value, state);
                    merge(&mut out, &taint);
                }
                out
            }
            ExprKind::Cast { ty, value } => {
                let taint = self.eval(value, state);
                if NUMERIC_TYPES.contains(&base_type_name(ty)) && !ty.contains('*') { Taint::new() } else { taint }
            }
            ExprKind::Block(_) => lookup(state, &Place::Block(expr.span)).unwrap_or_default(),
            ExprKind::Comprehension { clauses, conditions, element } => {
                for (bindings, iterable) in clauses {
                    let taint = self.eval(iterable, state);
                    self.bind(bindings, &taint, state);
                }
                for condition in conditions {
                    self.eval(condition, state);
                    self.refine(condition, Edge::True, state);
                }
                self.eval(element, state)
            }
            ExprKind::New { ty, args } => {
                let raw = codeforge_semantic::normalize_path(ty);
                let canonical = self.context.type_path(ty);
                let callee = Callee::Constructor(ty.clone());
                self.call(expr, None, args, (raw, canonical), callee, state)
            }
            ExprKind::Call { callee, args } => {
                let paths = match self.paths.get(&expr.span) {
                    Some(paths) => paths.clone(),
                    None => {
                        let raw = codeforge_semantic::normalize_path(&callee.path().unwrap_or_default());
                        let canonical = self.context.callee_path(callee, self.function).unwrap_or_else(|| raw.clone());
                        self.paths.insert(expr.span, (raw.clone(), canonical.clone()));
                        (raw, canonical)
                    }
                };
                let resolved = self.context.callee(callee, self.function);
                let receiver = match &callee.kind {
                    ExprKind::Member { object, .. } => Some(&**object),
                    // `callback()` may be a tainted value itself
                    ExprKind::Name(..) => None,
                    other => {
                        if !matches!(other, ExprKind::Lambda(_)) {
                            self.eval(callee, state);
                        }
                        None
                    }
                };
                self.call(expr, receiver, args, paths, resolved, state)
            }
        }
    }

    fn call(
        &mut self,
        expr: &'a Expr,
        receiver: Option<&'a Expr>,
        args: &'a [Arg],
        (raw, canonical): (String, String),
        callee: Callee,
        state: &mut State,
    ) -> Taint {
        let context = self.context;
        let name = raw.rsplit('.').next().unwrap_or(&raw).to_string();
        let receiver_taint = receiver.map(|r| self.eval(r, state)).unwrap_or_default();
        let arg_taints: Vec<Taint> = args.iter().map(|a| self.eval(&a.value, state)).collect();
        let view = CallView { raw: &raw, canonical: &canonical, args, function: self.function, context };

        for hit in self.model.call_sinks(&view) {
            let label: Name = if raw.is_empty() { name.as_str().into() } else { raw.as_str().into() };
            let sink = self.sink(hit.rule, label, expr.span);
            let everything = hit.arguments.is_empty() && hit.names.is_empty() && !hit.receiver;
            let mut position = 0;
            for (arg, taint) in args.iter().zip(&arg_taints) {
                let dangerous = match &arg.name {
                    Some(name) => hit.names.contains(name),
                    None => {
                        position += 1;
                        hit.arguments.contains(&(position - 1))
                    }
                };
                if everything || dangerous {
                    self.record(taint, sink);
                }
            }
            if hit.receiver {
                self.record(&receiver_taint, sink);
            }
        }

        let source = self.model.call_source(&view);
        if let Some(hit) = &source {
            let taint = self.source(hit.kind, hit.label.clone(), expr.span);
            if hit.arguments.is_empty() {
                return taint;
            }
            for position in &hit.arguments {
                if let Some(arg) = args.get(*position) {
                    self.taint_base(&arg.value, taint.clone(), state);
                }
            }
        }

        let mut all_args = Taint::new();
        arg_taints.iter().for_each(|t| {
            merge(&mut all_args, t);
        });
        if COPIES_TO_FIRST.contains(&name.as_str()) && !args.is_empty() {
            let mut copied = Taint::new();
            arg_taints[1..].iter().for_each(|t| {
                merge(&mut copied, t);
            });
            self.taint_base(&args[0].value, copied, state);
        } else if let (true, Some(receiver)) = (MUTATORS.contains(&name.as_str()) && !all_args.is_empty(), receiver) {
            self.taint_base(receiver, all_args.clone(), state);
        }

        let safe_for = self.model.sanitizer(&view);
        let is_numeric = NUMERIC_CONVERSIONS.contains(&name.as_str());
        let propagates = !OPAQUE_RESULTS.contains(&name.as_str()) && !is_numeric && safe_for != SAFE_FOR_ALL;

        // Callbacks of library functions receive elements of the receiver or the arguments.
        for arg in args {
            if let ExprKind::Lambda(id) = arg.value.kind {
                let mut input = receiver_taint.clone();
                merge(&mut input, &all_args);
                self.record(&input, Target::Callback(id));
            }
        }

        let next = self.facts.calls.len() as u32;
        let id = *self.call_ids.entry(expr.span).or_insert(next);
        if id == next {
            self.facts.calls.push(CallSite {
                callee,
                name: name.as_str().into(),
                argument_count: args.len() as u32,
                names: args.iter().filter_map(|a| a.name.clone()).collect(),
                span: expr.span,
                propagates,
                safe_for,
            });
        }
        self.record(&receiver_taint, Target::Arg(id, ArgRef::Receiver));
        let (mut position, mut named) = (0, 0);
        for (arg, taint) in args.iter().zip(&arg_taints) {
            let reference = if arg.name.is_some() {
                named += 1;
                ArgRef::Named(named - 1)
            } else {
                position += 1;
                ArgRef::Position(position - 1)
            };
            self.record(taint, Target::Arg(id, reference));
        }
        Self::origin(Origin::Call(id))
    }

    /// Clears a value that a condition has compared with something untainted.
    /// `shop = shops.get(id); if (shop != null)`: the map knows `id`, so it is not arbitrary.
    fn found_in_map(&mut self, left: &'a Expr, right: &'a Expr, state: &mut State) {
        let is_null = |e: &Expr| matches!(e.kind, ExprKind::Literal(Literal::Null));
        let (value, true) = (if is_null(left) { right } else { left }, is_null(left) != is_null(right)) else { return };
        if !matches!(self.context.module.language, Language::Java | Language::Kotlin) {
            return;
        }
        let lookup = match &value.kind {
            ExprKind::Name(_, Some(var)) => self.context.single_definition(*var),
            _ => Some(value),
        };
        if let Some(ExprKind::Call { callee, args }) = lookup.map(|l| &l.kind)
            && let (ExprKind::Member { property, .. }, [key]) = (&callee.kind, args.as_slice())
            && &**property == "get"
        {
            self.validated(&key.value, state);
        }
    }

    fn validated(&mut self, expr: &'a Expr, state: &mut State) {
        match &expr.kind {
            ExprKind::Name(_, Some(var)) => {
                let var = *var;
                state.retain(|p, _| !matches!(p, Place::Var(v) | Place::Member(v, _) if *v == var));
            }
            ExprKind::Member { object, property } => {
                if self.context.is_self(object) {
                    state.insert(Place::Own(property.clone()), Rc::default());
                } else if let ExprKind::Name(_, Some(var)) = object.kind {
                    state.insert(Place::Member(var, property.clone()), Rc::default());
                }
            }
            // `x.toLowerCase() == "a"`, `x.trim()`
            ExprKind::Call { callee, args } if args.is_empty() => {
                if let ExprKind::Member { object, .. } = &callee.kind {
                    self.validated(object, state);
                }
            }
            _ => {}
        }
    }
}

impl<'a> ForwardAnalysis<'a> for Analysis<'a, '_> {
    type State = State;

    fn entry(&mut self) -> State {
        let function = &self.context.module.functions[self.function as usize];
        let mut state = State::new();
        let mut position = 0;
        for param in &function.params {
            if param.receiver {
                continue;
            }
            let mut taint = Self::origin(Origin::Param(position));
            position += 1;
            if let Some((kind, label)) = self.model.parameter_source(function, param) {
                let source = self.source(kind, label, param.span);
                merge(&mut taint, &source);
            }
            // Numbers cannot carry an injection.
            if param
                .ty
                .as_ref()
                .is_some_and(|t| NUMERIC_TYPES.contains(&base_type_name(t)) && !t.contains(['[', '*', '<']))
            {
                taint.clear();
            }
            for binding in &param.bindings {
                if let Some(var) = binding.var {
                    if self.is_shared(var) {
                        self.record(&taint, Target::Shared(var));
                    }
                    state.insert(Place::Var(var), Rc::new(taint.clone()));
                }
            }
        }
        state
    }

    fn transfer(&mut self, op: &Op<'a>, _span: Span, state: &mut State) {
        match op {
            Op::Eval(e) | Op::Throw(Some(e)) | Op::Defer(e) => {
                self.eval(e, state);
            }
            Op::Let { bindings, init, destructure, .. } => {
                let taint = init.map(|e| self.eval(e, state)).unwrap_or_default();
                if let (true, Some(ExprKind::Sequence(values))) = (*destructure, init.map(|e| &e.kind))
                    && values.len() == bindings.len()
                {
                    for (binding, value) in bindings.iter().zip(values) {
                        let taint = self.eval(value, state);
                        self.bind(std::slice::from_ref(binding), &taint, state);
                    }
                    return;
                }
                self.bind(bindings, &taint, state);
                // `const { id } = req.query` reads one member per name.
                if let (true, true, Some(init)) = (*destructure, taint.is_empty(), init) {
                    self.destructured_sources(bindings, init, state);
                }
            }
            Op::Iterate { bindings, iterable } => {
                let taint = self.eval(iterable, state);
                self.bind(bindings, &taint, state);
            }
            Op::Match { bindings, subject } => {
                let taint = self.eval(subject, state);
                self.bind(bindings, &taint, state);
            }
            Op::Catch(binding) => self.bind(std::slice::from_ref(*binding), &Taint::new(), state),
            Op::Return(Some(e)) => {
                let taint = self.eval(e, state);
                self.record(&taint, Target::Return);
            }
            Op::BlockValue { block, value } => {
                let taint = self.eval(value, state);
                state.insert(Place::Block(block.span), Rc::new(taint));
            }
            Op::Return(None) | Op::Throw(None) => {}
        }
    }

    fn refine(&mut self, cond: &'a Expr, edge: Edge, state: &mut State) {
        let holds = edge == Edge::True;
        match &cond.kind {
            ExprKind::Unary { op: UnaryOp::Not, operand } => {
                self.refine(operand, if holds { Edge::False } else { Edge::True }, state);
            }
            ExprKind::Binary { op: BinaryOp::And, left, right } if holds => {
                self.refine(left, edge, state);
                self.refine(right, edge, state);
            }
            ExprKind::Binary { op: BinaryOp::Or, left, right } if !holds => {
                self.refine(left, edge, state);
                self.refine(right, edge, state);
            }
            ExprKind::Binary { op, left, right } => {
                let equal = match op {
                    BinaryOp::Eq | BinaryOp::Identical => holds,
                    BinaryOp::Ne | BinaryOp::NotIdentical => !holds,
                    _ => return,
                };
                if equal {
                    // Being equal to an untainted value makes it untainted. `x == null` is
                    // covered as well: null carries nothing.
                    let mut scratch = state.clone();
                    let (l, r) = (self.eval(left, &mut scratch), self.eval(right, &mut scratch));
                    match (l.is_empty(), r.is_empty()) {
                        (false, true) => self.validated(left, state),
                        (true, false) => self.validated(right, state),
                        _ => {}
                    }
                } else {
                    self.found_in_map(left, right, state);
                }
            }
            ExprKind::Call { callee, args } if holds => {
                let path = callee.path().unwrap_or_default();
                let name = path.rsplit(['.', ':']).next().unwrap_or(&path);
                if !VALIDATORS.contains(&name) {
                    return;
                }
                // `allowed.contains(x)`, `pattern.test(x)`, `in_array(x, list)`: the argument;
                // `x.matches("...")`, `x.isdigit()`: the receiver.
                let first = args.first();
                let receiver = match &callee.kind {
                    ExprKind::Member { object, .. } => Some(&**object),
                    _ => None,
                };
                let argument_is_constant =
                    first.is_none_or(|a| self.context.constant(&a.value, self.function).is_some());
                match (first, receiver) {
                    (_, Some(receiver)) if argument_is_constant => {
                        // `x.contains("..")` proves nothing about the rest of `x`.
                        if !matches!(name, "contains" | "includes" | "Contains" | "has") {
                            self.validated(receiver, state);
                        }
                    }
                    (Some(arg), _) => self.validated(&arg.value, state),
                    _ => {}
                }
            }
            _ => {}
        }
    }

    fn forget(&self, to: BlockId, state: &mut State) {
        state.retain(|place, _| match place {
            Place::Var(var) | Place::Member(var, _) => {
                let variable = self.context.variable(*var);
                let is_private = matches!(variable.kind, VariableKind::Local | VariableKind::Param)
                    && !variable.captured
                    && !variable.escapes;
                !is_private || self.live[to].contains(*var as usize)
            }
            _ => true,
        });
    }

    fn join(&mut self, into: &mut State, from: &State) -> bool {
        let mut changed = false;
        // A place that only one side has written falls back to its unwritten meaning on the
        // other side; for `this.x` that is the field itself.
        for (place, taint) in from {
            match into.get_mut(place) {
                Some(existing) if Rc::ptr_eq(existing, taint) => {}
                // Check first: writing would separate values that are still shared.
                Some(existing) => {
                    if !covers(existing, taint) {
                        if covers(taint, existing) {
                            *existing = taint.clone();
                            changed = true;
                        } else {
                            changed |= merge(Rc::make_mut(existing), taint);
                        }
                    }
                }
                None => {
                    let mut taint = (**taint).clone();
                    if let Place::Own(name) = place
                        && let Some(field) = self.field(name)
                    {
                        merge(&mut taint, &Self::origin(Origin::Field(field)));
                    }
                    if let Place::Member(var, _) = place
                        && let Some(whole) = into.get(&Place::Var(*var)).cloned()
                    {
                        merge(&mut taint, &whole);
                    }
                    into.insert(place.clone(), Rc::new(taint));
                    changed = true;
                }
            }
        }
        let missing: BTreeSet<Place> =
            into.keys().filter(|p| matches!(p, Place::Own(_)) && !from.contains_key(p)).cloned().collect();
        for place in missing {
            if let Place::Own(name) = &place
                && let Some(field) = self.field(name)
            {
                let origin = Self::origin(Origin::Field(field));
                let existing = into.get_mut(&place).expect("present");
                if !covers(existing, &origin) {
                    changed |= merge(Rc::make_mut(existing), &origin);
                }
            }
        }
        changed
    }
}

impl<'a> Analysis<'a, '_> {
    fn destructured_sources(&mut self, bindings: &'a [Binding], init: &'a Expr, state: &mut State) {
        let Some(base) = init.path() else { return };
        let canonical = self.context.canonical(init, self.function).unwrap_or_else(|| base.clone());
        for binding in bindings {
            let raw = format!("{base}.{}", binding.name);
            let full = format!("{canonical}.{}", binding.name);
            if let Some((kind, label)) = self.model.value_source(&raw, &full) {
                let taint = self.source(kind, label, binding.span);
                self.bind(std::slice::from_ref(binding), &taint, state);
            }
        }
    }
}
