//! Interprocedural taint propagation.
//!
//! Works on [`FunctionFacts`] only. Each function gets a summary (which parameters reach
//! which sinks, the return value or a field). Sources are then followed along local edges;
//! calls into the project use the summary of the callee, calls to unknown code pass taint
//! from the arguments to the result unless the call is known to be harmless.

use crate::taint::{ArgRef, FunctionFacts, Origin, RuleMask, SAFE_FOR_ALL, SourceFact, Target};
use codeforge_core::Span;
use codeforge_ir::{FunctionId, VarId};
use codeforge_semantic::{FunctionKey, ProjectIndex};
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

/// Upper bound on states explored per source. Reached only by pathological code.
const MAX_STATES: usize = 20_000;
const MAX_TRACE: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum StepKind {
    /// Stored in a variable or field.
    Assign,
    /// Passed to a function of the project.
    Call,
    /// Returned to a caller.
    Return,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Step {
    pub file: u32,
    pub span: Span,
    pub kind: StepKind,
}

/// A path from a source to a sink.
#[derive(Debug, Clone)]
pub struct TaintPath {
    pub rule: u16,
    pub source_file: u32,
    pub source: SourceFact,
    pub sink_file: u32,
    pub sink_span: Span,
    pub sink_label: String,
    pub steps: Vec<Step>,
}

/// Node of the project-wide value-flow graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Node {
    Shared(u32, VarId),
    Field(u32, u32, u32), // file, type, interned name
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Reach {
    safe_for: RuleMask,
    steps: Vec<Step>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Summary {
    /// Per input (parameter position, or `RECEIVER`).
    inputs: BTreeMap<u32, InputSummary>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct InputSummary {
    returns: Option<Reach>,
    sinks: BTreeMap<(u16, u32, Span), (String, Reach)>,
    /// Fields and shared variables written with the value.
    stores: BTreeMap<Node, Reach>,
}

const RECEIVER: u32 = u32::MAX;

/// `facts[file][function]` are the per-function results.
pub struct Propagation<'a> {
    index: &'a ProjectIndex<'a>,
    facts: &'a [&'a [FunctionFacts]],
    /// Resolved targets per function and call site.
    targets: HashMap<(FunctionKey, u32), Vec<FunctionKey>>,
    callers: HashMap<FunctionKey, Vec<(FunctionKey, u32)>>,
    /// Edges by origin, per function.
    outgoing: HashMap<(FunctionKey, Origin), Vec<usize>>,
    readers: HashMap<Node, Vec<(FunctionKey, Origin)>>,
    field_names: HashMap<String, u32>,
    summaries: HashMap<FunctionKey, Summary>,
}

impl<'a> Propagation<'a> {
    pub fn new(index: &'a ProjectIndex<'a>, facts: &'a [&'a [FunctionFacts]]) -> Self {
        let mut p = Propagation {
            index,
            facts,
            targets: HashMap::new(),
            callers: HashMap::new(),
            outgoing: HashMap::new(),
            readers: HashMap::new(),
            field_names: HashMap::new(),
            summaries: HashMap::new(),
        };
        let functions = p.functions();
        // By far the most expensive step in large projects, and independent for each function.
        let resolved: Vec<Vec<Vec<FunctionKey>>> = functions
            .par_iter()
            .map(|key| {
                let calls = &p.facts_of(*key).calls;
                calls.iter().map(|call| index.resolve_call(*key, &call.callee, call.argument_count as usize)).collect()
            })
            .collect();
        for (key, targets_of_calls) in functions.into_iter().zip(resolved) {
            let facts = p.facts_of(key);
            for (id, targets) in targets_of_calls.into_iter().enumerate() {
                for target in &targets {
                    p.callers.entry(*target).or_default().push((key, id as u32));
                }
                if !targets.is_empty() {
                    p.targets.insert((key, id as u32), targets);
                }
            }
            for (i, edge) in facts.edges.iter().enumerate() {
                p.outgoing.entry((key, edge.from)).or_default().push(i);
            }
            let mut origins: Vec<Origin> = facts.edges.iter().map(|e| e.from).collect();
            origins.dedup();
            for origin in origins {
                if let Some(node) = p.global_node(key, origin) {
                    p.readers.entry(node).or_default().push((key, origin));
                }
            }
        }
        p.summarize();
        p
    }

    fn functions(&self) -> Vec<FunctionKey> {
        let per_file = self.facts.iter().enumerate();
        per_file
            .flat_map(|(file, functions)| {
                (0..functions.len()).map(move |f| FunctionKey { file: file as u32, function: f as FunctionId })
            })
            .collect()
    }

    fn facts_of(&self, key: FunctionKey) -> &'a FunctionFacts {
        &self.facts[key.file as usize][key.function as usize]
    }

    fn intern(&mut self, name: &str) -> u32 {
        let next = self.field_names.len() as u32;
        *self.field_names.entry(name.to_string()).or_insert(next)
    }

    /// Fields and captured variables are visible to several functions.
    fn global_node(&mut self, key: FunctionKey, origin: Origin) -> Option<Node> {
        match origin {
            Origin::Shared(var) => Some(Node::Shared(key.file, var)),
            Origin::Field(field) => {
                let (ty, name) = &self.facts_of(key).fields[field as usize];
                let name = self.intern(name);
                Some(Node::Field(key.file, *ty, name))
            }
            _ => None,
        }
    }

    fn store_node(&self, key: FunctionKey, target: Target) -> Option<Node> {
        match target {
            Target::Shared(var) => Some(Node::Shared(key.file, var)),
            Target::Field(field) => {
                let (ty, name) = &self.facts_of(key).fields[field as usize];
                // A field nobody reads was never interned.
                Some(Node::Field(key.file, *ty, *self.field_names.get(&**name)?))
            }
            _ => None,
        }
    }

    fn input_of(&self, caller: FunctionKey, call: u32, callee: FunctionKey, argument: ArgRef) -> Option<u32> {
        let symbol = self.index.function(callee);
        match argument {
            ArgRef::Receiver => Some(RECEIVER),
            ArgRef::Position(position) => {
                let last = symbol.params.len().checked_sub(1)? as u32;
                if symbol.variadic { Some(position.min(last)) } else { (position <= last).then_some(position) }
            }
            ArgRef::Named(name) => {
                let name = &self.facts_of(caller).calls[call as usize].names[name as usize];
                symbol.params.iter().position(|p| p == name).map(|p| p as u32)
            }
        }
    }

    fn inputs(&self, key: FunctionKey) -> Vec<u32> {
        let mut inputs = BTreeSet::new();
        for edge in &self.facts_of(key).edges {
            match edge.from {
                Origin::Param(p) => {
                    inputs.insert(p);
                }
                Origin::Receiver => {
                    inputs.insert(RECEIVER);
                }
                _ => {}
            }
        }
        inputs.into_iter().collect()
    }

    /// Inputs that data from any source can reach, ignoring sanitizers and call contexts. All
    /// other functions need no summary, which in large projects is the vast majority.
    fn reachable_inputs(&self) -> BTreeMap<FunctionKey, BTreeSet<u32>> {
        let mut relevant: BTreeMap<FunctionKey, BTreeSet<u32>> = BTreeMap::new();
        let mut seen: HashSet<(FunctionKey, Origin)> = HashSet::new();
        let mut stack: Vec<(FunctionKey, Origin)> = Vec::new();
        for key in self.functions() {
            stack.extend((0..self.facts_of(key).sources.len()).map(|id| (key, Origin::Source(id as u32))));
        }
        while let Some((key, origin)) = stack.pop() {
            if !seen.insert((key, origin)) {
                continue;
            }
            let facts = self.facts_of(key);
            for &i in self.outgoing.get(&(key, origin)).into_iter().flatten() {
                match facts.edges[i].to {
                    Target::Sink(_) => {}
                    Target::Return => {
                        stack.extend(
                            self.callers
                                .get(&key)
                                .into_iter()
                                .flatten()
                                .map(|(caller, call)| (*caller, Origin::Call(*call))),
                        );
                    }
                    to @ (Target::Shared(_) | Target::Field(_)) => {
                        let node = self.store_node(key, to);
                        stack.extend(node.and_then(|n| self.readers.get(&n)).into_iter().flatten().copied());
                    }
                    Target::Callback(function) => {
                        let target = FunctionKey { file: key.file, function };
                        stack.extend(
                            self.inputs(target)
                                .into_iter()
                                .filter(|i| *i != RECEIVER)
                                .map(|i| (target, Origin::Param(i))),
                        );
                    }
                    Target::Arg(call, argument) => match self.targets.get(&(key, call)) {
                        None => stack.push((key, Origin::Call(call))),
                        Some(targets) => {
                            for callee in targets {
                                if let Some(input) = self.input_of(key, call, *callee, argument) {
                                    relevant.entry(*callee).or_default().insert(input);
                                    stack.push((
                                        *callee,
                                        if input == RECEIVER { Origin::Receiver } else { Origin::Param(input) },
                                    ));
                                }
                            }
                        }
                    },
                }
            }
        }
        relevant
    }

    /// Computes summaries; recursion is handled by iterating to a fixed point.
    fn summarize(&mut self) {
        let relevant = self.reachable_inputs();
        let mut queue: VecDeque<FunctionKey> = relevant.keys().copied().collect();
        let mut queued: BTreeSet<FunctionKey> = queue.iter().copied().collect();
        let mut rounds: HashMap<FunctionKey, u32> = HashMap::new();
        while let Some(key) = queue.pop_front() {
            queued.remove(&key);
            let round = rounds.entry(key).or_default();
            *round += 1;
            if *round > 20 {
                continue;
            }
            let mut summary = Summary::default();
            for &input in &relevant[&key] {
                let origin = if input == RECEIVER { Origin::Receiver } else { Origin::Param(input) };
                let result = self.explore_local(key, origin);
                if result != InputSummary::default() {
                    summary.inputs.insert(input, result);
                }
            }
            let changed = self.summaries.get(&key).map_or(summary != Summary::default(), |old| *old != summary);
            if changed {
                self.summaries.insert(key, summary);
                for (caller, _) in self.callers.get(&key).into_iter().flatten() {
                    if relevant.contains_key(caller) && queued.insert(*caller) {
                        queue.push_back(*caller);
                    }
                }
            }
        }
    }

    /// Follows one input through the body of a function, using the summaries of its callees.
    fn explore_local(&self, key: FunctionKey, start: Origin) -> InputSummary {
        let mut out = InputSummary::default();
        let mut seen: BTreeMap<Origin, RuleMask> = BTreeMap::new();
        let mut queue = VecDeque::from([(start, Reach { safe_for: 0, steps: Vec::new() })]);
        while let Some((origin, reach)) = queue.pop_front() {
            if !visit(&mut seen, origin, reach.safe_for) {
                continue;
            }
            self.follow(key, origin, &reach, &mut |event| match event {
                Event::Sink { rule, file, span, label, reach } => {
                    out.sinks.entry((rule, file, span)).or_insert_with(|| (label.to_string(), reach));
                }
                Event::Continue(origin, reach) => queue.push_back((origin, reach)),
                Event::Return(reach) => match &mut out.returns {
                    Some(old) if old.safe_for & reach.safe_for != old.safe_for => *old = reach,
                    Some(_) => {}
                    slot => *slot = Some(reach),
                },
                Event::Store(node, reach) => {
                    out.stores.entry(node).or_insert(reach);
                }
                Event::Callback(..) => {}
            });
        }
        out
    }

    /// Reports everything reachable from `origin` in one step inside `key`.
    fn follow(&self, key: FunctionKey, origin: Origin, reach: &Reach, emit: &mut dyn FnMut(Event)) {
        let facts = self.facts_of(key);
        for &i in self.outgoing.get(&(key, origin)).into_iter().flatten() {
            let edge = &facts.edges[i];
            let safe_for = reach.safe_for | edge.safe_for;
            if safe_for == SAFE_FOR_ALL {
                continue;
            }
            let assigns = edge.steps.iter().map(|span| Step { file: key.file, span: *span, kind: StepKind::Assign });
            let next = Reach { safe_for, steps: extend(&reach.steps, assigns) };
            match edge.to {
                Target::Sink(sink) => {
                    let sink = &facts.sinks[sink as usize];
                    if safe_for & (1 << sink.rule) == 0 {
                        emit(Event::Sink {
                            rule: sink.rule,
                            file: key.file,
                            span: sink.span,
                            label: &sink.label,
                            reach: next,
                        });
                    }
                }
                Target::Return => emit(Event::Return(next)),
                Target::Shared(_) | Target::Field(_) => {
                    if let Some(node) = self.store_node(key, edge.to) {
                        emit(Event::Store(node, next));
                    }
                }
                Target::Callback(function) => emit(Event::Callback(function, next)),
                Target::Arg(call, argument) => self.follow_call(key, call, argument, next, emit),
            }
        }
    }

    fn follow_call(&self, key: FunctionKey, call: u32, argument: ArgRef, reach: Reach, emit: &mut dyn FnMut(Event)) {
        let site = &self.facts_of(key).calls[call as usize];
        let Some(targets) = self.targets.get(&(key, call)) else {
            let safe_for = reach.safe_for | site.safe_for;
            if site.propagates && safe_for != SAFE_FOR_ALL {
                emit(Event::Continue(Origin::Call(call), Reach { safe_for, steps: reach.steps }));
            }
            return;
        };
        let step = Step { file: key.file, span: site.span, kind: StepKind::Call };
        for callee in targets {
            let Some(input) = self.input_of(key, call, *callee, argument) else { continue };
            let Some(summary) = self.summaries.get(callee).and_then(|s| s.inputs.get(&input)) else { continue };
            for ((rule, file, span), (label, inner)) in &summary.sinks {
                let safe_for = reach.safe_for | inner.safe_for;
                if safe_for & (1 << rule) == 0 {
                    let steps = extend(&reach.steps, std::iter::once(step).chain(inner.steps.iter().copied()));
                    emit(Event::Sink {
                        rule: *rule,
                        file: *file,
                        span: *span,
                        label,
                        reach: Reach { safe_for, steps },
                    });
                }
            }
            for (node, inner) in &summary.stores {
                let steps = extend(&reach.steps, std::iter::once(step).chain(inner.steps.iter().copied()));
                emit(Event::Store(*node, Reach { safe_for: reach.safe_for | inner.safe_for, steps }));
            }
            if let Some(inner) = &summary.returns {
                let safe_for = reach.safe_for | inner.safe_for | site.safe_for;
                let steps = extend(&reach.steps, std::iter::once(step));
                emit(Event::Continue(Origin::Call(call), Reach { safe_for, steps }));
            }
        }
    }

    /// Follows every source to every sink. Paths are sorted and unique per rule, source and sink.
    pub fn paths(&self) -> Vec<TaintPath> {
        let mut found: BTreeMap<(u32, Span, u16, u32, Span), TaintPath> = BTreeMap::new();
        for key in self.functions() {
            for (id, source) in self.facts_of(key).sources.iter().enumerate() {
                self.explore_source(key, id as u32, source, &mut found);
            }
        }
        found.into_values().collect()
    }

    fn explore_source(
        &self,
        key: FunctionKey,
        id: u32,
        source: &SourceFact,
        found: &mut BTreeMap<(u32, Span, u16, u32, Span), TaintPath>,
    ) {
        let mut seen: BTreeMap<(FunctionKey, Origin), RuleMask> = BTreeMap::new();
        let mut stored: BTreeMap<Node, RuleMask> = BTreeMap::new();
        let mut queue = VecDeque::from([(key, Origin::Source(id), Reach { safe_for: 0, steps: Vec::new() })]);
        let mut budget = MAX_STATES;
        while let Some((function, origin, reach)) = queue.pop_front() {
            if !visit(&mut seen, (function, origin), reach.safe_for) {
                continue;
            }
            budget -= 1;
            if budget == 0 {
                return;
            }
            let mut next = Vec::new();
            self.follow(function, origin, &reach, &mut |event| match event {
                Event::Sink { rule, file, span, label, reach } => {
                    let path = || TaintPath {
                        rule,
                        source_file: key.file,
                        source: source.clone(),
                        sink_file: file,
                        sink_span: span,
                        sink_label: label.to_string(),
                        steps: reach.steps.clone(),
                    };
                    found.entry((file, span, rule, key.file, source.span)).or_insert_with(path);
                }
                Event::Continue(origin, reach) => next.push((function, origin, reach)),
                // The caller sees a tainted result.
                Event::Return(reach) => {
                    for (caller, call) in self.callers.get(&function).into_iter().flatten() {
                        let site = &self.facts_of(*caller).calls[*call as usize];
                        let step = Step { file: caller.file, span: site.span, kind: StepKind::Return };
                        let safe_for = reach.safe_for | site.safe_for;
                        let steps = extend(&reach.steps, std::iter::once(step));
                        next.push((*caller, Origin::Call(*call), Reach { safe_for, steps }));
                    }
                }
                Event::Store(node, reach) => {
                    if visit(&mut stored, node, reach.safe_for) {
                        for (reader, origin) in self.readers.get(&node).into_iter().flatten() {
                            next.push((*reader, *origin, reach.clone()));
                        }
                    }
                }
                Event::Callback(callback, reach) => {
                    let target = FunctionKey { file: function.file, function: callback };
                    for input in self.inputs(target).into_iter().filter(|i| *i != RECEIVER) {
                        next.push((target, Origin::Param(input), reach.clone()));
                    }
                }
            });
            queue.extend(next);
        }
    }

    /// Functions that some call in the project resolves to.
    pub fn called_functions(&self) -> BTreeSet<FunctionKey> {
        self.callers.keys().copied().collect()
    }
}

enum Event<'e> {
    Sink { rule: u16, file: u32, span: Span, label: &'e str, reach: Reach },
    Continue(Origin, Reach),
    Return(Reach),
    Store(Node, Reach),
    Callback(FunctionId, Reach),
}

/// Records a visit. A second visit is only worthwhile if fewer rules are satisfied.
fn visit<K: Ord>(seen: &mut BTreeMap<K, RuleMask>, key: K, safe_for: RuleMask) -> bool {
    match seen.get_mut(&key) {
        Some(old) if *old & safe_for == *old => false,
        Some(old) => {
            *old &= safe_for;
            true
        }
        None => {
            seen.insert(key, safe_for);
            true
        }
    }
}

fn extend(steps: &[Step], more: impl IntoIterator<Item = Step>) -> Vec<Step> {
    let mut out = steps.to_vec();
    for step in more {
        if out.len() >= MAX_TRACE {
            break;
        }
        if out.last() != Some(&step) {
            out.push(step);
        }
    }
    out
}
