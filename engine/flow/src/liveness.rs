//! Backward liveness: finds assignments whose value is never read.

use crate::bitset::BitSet;
use crate::cfg::{Cfg, Op};
use codeforge_core::Span;
use codeforge_ir::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Event {
    Use(VarId),
    /// `certain` is false when the assignment may be skipped, e.g. on the right of `&&`.
    Def {
        var: VarId,
        span: Span,
        certain: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DeadStore {
    pub span: Span,
    pub var: VarId,
}

/// Uses and definitions in evaluation order.
fn events(op: &Op) -> Vec<Event> {
    let mut out = Vec::new();
    let bind = |bindings: &[Binding], out: &mut Vec<Event>| {
        out.extend(bindings.iter().filter_map(|b| b.var.map(|var| Event::Def { var, span: b.span, certain: true })));
    };
    match op {
        Op::Eval(e) | Op::Defer(e) | Op::BlockValue { value: e, .. } | Op::Return(Some(e)) | Op::Throw(Some(e)) => {
            expr_events(e, true, &mut out);
        }
        Op::Let { bindings, init, .. } => {
            if let Some(init) = init {
                expr_events(init, true, &mut out);
                bind(bindings, &mut out);
            }
        }
        Op::Iterate { bindings, .. } | Op::Match { bindings, .. } => bind(bindings, &mut out),
        Op::Catch(binding) => bind(std::slice::from_ref(binding), &mut out),
        Op::Return(None) | Op::Throw(None) => {}
    }
    out
}

fn expr_events(expr: &Expr, certain: bool, out: &mut Vec<Event>) {
    match &expr.kind {
        ExprKind::Name(_, Some(var)) => out.push(Event::Use(*var)),
        // Lowered separately by the CFG.
        ExprKind::Block(_) => {}
        ExprKind::Assign { target, op, value } => {
            expr_events(value, certain, out);
            if op.is_some() {
                expr_events(target, certain, out);
            }
            target_events(target, certain, out);
        }
        ExprKind::Unary { op: UnaryOp::Step, operand } => {
            expr_events(operand, certain, out);
            target_events(operand, certain, out);
        }
        ExprKind::Bind { bindings, value, .. } => {
            expr_events(value, certain, out);
            out.extend(bindings.iter().filter_map(|b| b.var.map(|var| Event::Def { var, span: b.span, certain })));
        }
        ExprKind::Binary { op: BinaryOp::And | BinaryOp::Or | BinaryOp::Coalesce, left, right } => {
            expr_events(left, certain, out);
            expr_events(right, false, out);
        }
        ExprKind::Conditional { cond, then, otherwise } => {
            expr_events(cond, certain, out);
            expr_events(then, false, out);
            expr_events(otherwise, false, out);
        }
        _ => visit::children(expr, &mut |child| expr_events(child, certain, out)),
    }
}

fn target_events(target: &Expr, certain: bool, out: &mut Vec<Event>) {
    match &target.kind {
        ExprKind::Name(_, Some(var)) => out.push(Event::Def { var: *var, span: target.span, certain }),
        ExprKind::Sequence(items) | ExprKind::Other(items) => items.iter().for_each(|i| target_events(i, certain, out)),
        ExprKind::Map(entries) => entries.iter().for_each(|(_, v)| target_events(v, certain, out)),
        // `a.b = x` and `a[i] = x` read `a`.
        _ => expr_events(target, certain, out),
    }
}

/// Turns the variables read after `events` into those read from its start on.
fn backward(live: &mut BitSet, events: &[Event], mut dead: Option<&mut Vec<DeadStore>>) {
    for event in events.iter().rev() {
        match *event {
            Event::Use(var) => live.insert(var as usize),
            Event::Def { var, span, certain } => {
                if let Some(dead) = dead.as_mut()
                    && !live.contains(var as usize)
                {
                    dead.push(DeadStore { span, var });
                }
                if certain {
                    live.remove(var as usize);
                }
            }
        }
    }
}

/// Variables read after each block.
fn live_out(cfg: &Cfg, block_events: &[Vec<Event>], count: usize) -> Vec<BitSet> {
    let predecessors = cfg.predecessors();
    let mut live_out: Vec<BitSet> = vec![BitSet::new(count); cfg.blocks.len()];
    let mut work: std::collections::BTreeSet<usize> = (0..cfg.blocks.len()).collect();
    while let Some(id) = work.pop_last() {
        let mut live = live_out[id].clone();
        backward(&mut live, &block_events[id], None);
        for pred in &predecessors[id] {
            if live_out[*pred].union(&live) {
                work.insert(*pred);
            }
        }
    }
    live_out
}

/// Variables that may be read from the start of each block on. Unlike at run time, a collection
/// counts as read in each iteration and a subject in each `case`: that is where the analyses
/// look at them.
pub fn live_in(cfg: &Cfg, module: &Module) -> Vec<BitSet> {
    let mut block_events: Vec<Vec<Event>> = Vec::new();
    for block in &cfg.blocks {
        let mut all = Vec::new();
        for (op, _) in &block.ops {
            if let Op::Iterate { iterable: read, .. } | Op::Match { subject: read, .. } = op {
                expr_events(read, true, &mut all);
            }
            all.extend(events(op));
        }
        block_events.push(all);
    }
    let mut live = live_out(cfg, &block_events, module.variables.len());
    live.iter_mut().zip(&block_events).for_each(|(live, events)| backward(live, events, None));
    live
}

/// Assignments that every path overwrites or abandons before reading the value.
pub fn dead_stores(cfg: &Cfg, module: &Module) -> Vec<DeadStore> {
    let block_events: Vec<Vec<Event>> =
        cfg.blocks.iter().map(|b| b.ops.iter().flat_map(|(op, _)| events(op)).collect()).collect();
    let live_out = live_out(cfg, &block_events, module.variables.len());
    let reachable = cfg.reachable();
    let mut dead = Vec::new();
    for id in (0..cfg.blocks.len()).filter(|id| reachable[*id]) {
        let mut live = live_out[id].clone();
        backward(&mut live, &block_events[id], Some(&mut dead));
    }
    dead.retain(|d| {
        let variable = &module.variables[d.var as usize];
        variable.kind == VariableKind::Local && !variable.captured && !variable.escapes && !variable.destructured
    });
    dead.sort();
    dead.dedup();
    dead
}
