//! Control-flow graph construction.

use codeforge_core::{Language, Name, Span};
use codeforge_ir::*;
use std::collections::HashMap;

pub type BlockId = usize;

/// One evaluation step. Operations borrow from the IR.
#[derive(Debug, Clone, Copy)]
pub enum Op<'a> {
    Eval(&'a Expr),
    Let {
        bindings: &'a [Binding],
        init: Option<&'a Expr>,
        destructure: bool,
        managed: bool,
    },
    /// Binds the next element of `iterable`.
    Iterate {
        bindings: &'a [Binding],
        iterable: &'a Expr,
    },
    /// Binds parts of the matched value.
    Match {
        bindings: &'a [Binding],
        subject: &'a Expr,
    },
    Catch(&'a Binding),
    Return(Option<&'a Expr>),
    Throw(Option<&'a Expr>),
    Defer(&'a Expr),
    /// `value` becomes the result of the block expression `block`.
    BlockValue {
        block: &'a Expr,
        value: &'a Expr,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Edge {
    Next,
    /// The condition evaluated last in the block holds, or a `case` matched.
    True,
    False,
    Exception,
}

#[derive(Debug, Default)]
pub struct Block<'a> {
    pub ops: Vec<(Op<'a>, Span)>,
    pub succs: Vec<(BlockId, Edge)>,
    /// Follows a call that never returns, such as `System.exit()`. Compilers often demand
    /// code there, so it is unreachable but not worth reporting.
    pub after_noreturn: bool,
}

#[derive(Debug)]
pub struct Cfg<'a> {
    pub blocks: Vec<Block<'a>>,
    pub entry: BlockId,
    pub exit: BlockId,
}

struct Jump {
    label: Option<Name>,
    /// Labelled block, which only `break label` leaves.
    only_labeled: bool,
    break_to: BlockId,
    /// `None` for `switch`, which `continue` passes through.
    continue_to: Option<BlockId>,
    /// Number of enclosing `finally` blocks outside of the statement.
    finally_depth: usize,
}

struct Finally {
    entry: BlockId,
    /// Where control goes after the `finally` block, besides falling through.
    targets: Vec<(BlockId, usize)>,
}

struct Builder<'a> {
    cfg: Cfg<'a>,
    /// `None` after a jump.
    current: Option<BlockId>,
    jumps: Vec<Jump>,
    finallies: Vec<Finally>,
    /// Entries of the innermost active catch clauses.
    handlers: Vec<Vec<BlockId>>,
    labels: HashMap<Name, BlockId>,
    pending_label: Option<Name>,
    switch_catches_break: bool,
    noreturn: bool,
}

impl<'a> Cfg<'a> {
    pub fn build(body: &'a [Stmt], language: Language) -> Cfg<'a> {
        let cfg = Cfg { blocks: vec![Block::default(), Block::default()], entry: 0, exit: 1 };
        let mut builder = Builder {
            cfg,
            current: Some(0),
            jumps: Vec::new(),
            finallies: Vec::new(),
            handlers: Vec::new(),
            labels: HashMap::new(),
            pending_label: None,
            switch_catches_break: !matches!(
                language,
                Language::Rust | Language::Kotlin | Language::Python | Language::Lua | Language::Sql
            ),
            noreturn: false,
        };
        builder.stmts(body, None);
        if let Some(last) = builder.current {
            builder.edge(last, 1, Edge::Next);
        }
        builder.cfg
    }

    pub fn reachable(&self) -> Vec<bool> {
        let mut seen = vec![false; self.blocks.len()];
        let mut stack = vec![self.entry];
        while let Some(id) = stack.pop() {
            if !std::mem::replace(&mut seen[id], true) {
                stack.extend(self.blocks[id].succs.iter().map(|(s, _)| *s));
            }
        }
        seen
    }

    pub fn predecessors(&self) -> Vec<Vec<BlockId>> {
        let mut out = vec![Vec::new(); self.blocks.len()];
        for (id, block) in self.blocks.iter().enumerate() {
            for (succ, _) in &block.succs {
                out[*succ].push(id);
            }
        }
        out
    }

    /// Blocks in reverse postorder, reachable ones only.
    pub fn reverse_postorder(&self) -> Vec<BlockId> {
        let mut seen = vec![false; self.blocks.len()];
        let mut order = Vec::new();
        let mut stack = vec![(self.entry, 0)];
        seen[self.entry] = true;
        while let Some((id, next)) = stack.pop() {
            match self.blocks[id].succs.get(next) {
                Some((succ, _)) => {
                    stack.push((id, next + 1));
                    if !std::mem::replace(&mut seen[*succ], true) {
                        stack.push((*succ, 0));
                    }
                }
                None => order.push(id),
            }
        }
        order.reverse();
        order
    }

    /// Start of each unreachable region: spans of code that no path executes.
    pub fn unreachable_code(&self) -> Vec<Span> {
        let reachable = self.reachable();
        let mut has_unreachable_pred = vec![false; self.blocks.len()];
        for (id, block) in self.blocks.iter().enumerate().filter(|(id, _)| !reachable[*id]) {
            for (succ, _) in block.succs.iter().filter(|(s, _)| *s != id) {
                has_unreachable_pred[*succ] = true;
            }
        }
        let mut out: Vec<Span> = Vec::new();
        for (id, block) in self.blocks.iter().enumerate() {
            if !reachable[id]
                && !has_unreachable_pred[id]
                && !block.after_noreturn
                && let Some((_, span)) = block.ops.first()
            {
                out.push(*span);
            }
        }
        out.sort();
        out
    }
}

fn constant_condition(expr: &Expr) -> Option<bool> {
    match &expr.kind {
        ExprKind::Literal(Literal::Bool(b)) => Some(*b),
        ExprKind::Literal(Literal::Num(n)) => Some(&**n != "0"),
        ExprKind::Unary { op: UnaryOp::Not, operand } => constant_condition(operand).map(|b| !b),
        _ => None,
    }
}

/// Calls that end the process or always throw.
fn never_returns(expr: &Expr) -> bool {
    let ExprKind::Call { callee, .. } = &expr.kind else { return false };
    let Some(path) = callee.path() else { return false };
    let name = path.rsplit(['.', ':']).next().unwrap_or(&path);
    match name {
        "exit" => matches!(
            path.as_str(),
            "exit"
                | "System.exit"
                | "sys.exit"
                | "process.exit"
                | "os.exit"
                | "std.process.exit"
                | "process.process.exit"
                | "Environment.Exit"
        ),
        "Exit" => matches!(path.as_str(), "os.Exit" | "Environment.Exit"),
        "_exit" | "abort" | "die" | "exitProcess" | "panic" => {
            !path.contains('.') || path.starts_with("std.") || path.starts_with("os.")
        }
        "Fatal" | "Fatalf" | "Fatalln" | "Panic" | "Panicf" => path.starts_with("log."),
        "panic!" | "unreachable!" | "todo!" | "unimplemented!" => true,
        _ => false,
    }
}

impl<'a> Builder<'a> {
    fn new_block(&mut self) -> BlockId {
        self.cfg.blocks.push(Block { after_noreturn: self.noreturn, ..Block::default() });
        self.cfg.blocks.len() - 1
    }

    fn edge(&mut self, from: BlockId, to: BlockId, kind: Edge) {
        if !self.cfg.blocks[from].succs.contains(&(to, kind)) {
            self.cfg.blocks[from].succs.push((to, kind));
        }
    }

    /// The block to append to. After a jump this opens a block without predecessors.
    fn here(&mut self) -> BlockId {
        match self.current {
            Some(id) => id,
            None => {
                let id = self.new_block();
                self.current = Some(id);
                id
            }
        }
    }

    /// Continues in `block`, linking it if the current position is reachable from here.
    fn flow_into(&mut self, block: BlockId, kind: Edge) {
        if let Some(current) = self.current.take() {
            self.edge(current, block, kind);
        }
    }

    fn enter(&mut self, block: BlockId) {
        self.current = Some(block);
        self.noreturn = self.cfg.blocks[block].after_noreturn;
    }

    fn op(&mut self, op: Op<'a>, span: Span) {
        let nested: &[Option<&'a Expr>] = match &op {
            Op::Eval(e) | Op::Defer(e) | Op::BlockValue { value: e, .. } => &[Some(*e)],
            Op::Let { init, .. } => &[*init],
            Op::Iterate { iterable, .. } => &[Some(*iterable)],
            Op::Match { .. } | Op::Catch(_) => &[],
            Op::Return(e) | Op::Throw(e) => &[*e],
        };
        for expr in nested.iter().flatten() {
            self.nested_blocks(expr);
        }
        let mut block = self.here();
        // Inside `try`, each statement may be the one that throws: give it its own block.
        if !self.handlers.is_empty() && !self.cfg.blocks[block].ops.is_empty() {
            let next = self.new_block();
            self.flow_into(next, Edge::Next);
            self.enter(next);
            block = next;
        }
        self.cfg.blocks[block].ops.push((op, span));
    }

    /// Lowers the statements of block expressions before the operation that uses their value.
    fn nested_blocks(&mut self, expr: &'a Expr) {
        if let ExprKind::Block(body) = &expr.kind {
            self.stmts(body, Some(expr));
            return;
        }
        let mut found = Vec::new();
        visit::children(expr, &mut |child| found.push(child));
        for child in found {
            self.nested_blocks(child);
        }
    }

    fn jump(&mut self, target: BlockId, target_depth: usize) {
        let Some(current) = self.current.take() else { return };
        self.route(current, target, target_depth, self.finallies.len(), Edge::Next);
    }

    /// Edge to `target` that passes through every `finally` between here and there.
    fn route(&mut self, from: BlockId, target: BlockId, target_depth: usize, depth: usize, kind: Edge) {
        if depth > target_depth {
            let finally = &mut self.finallies[depth - 1];
            if !finally.targets.contains(&(target, target_depth)) {
                finally.targets.push((target, target_depth));
            }
            let entry = finally.entry;
            self.edge(from, entry, kind);
        } else {
            self.edge(from, target, kind);
        }
    }

    /// `value_of` is the block expression whose result the last statement produces.
    fn stmts(&mut self, stmts: &'a [Stmt], value_of: Option<&'a Expr>) {
        let last = stmts.len().saturating_sub(1);
        // Java `yield v` is lowered to the value followed by `break`.
        let yields =
            matches!(stmts, [.., Stmt { kind: StmtKind::Expr(_), .. }, Stmt { kind: StmtKind::Break(None), .. }]);
        for (i, stmt) in stmts.iter().enumerate() {
            let is_value = i == last || (yields && i + 1 == last);
            self.stmt(stmt, if is_value { value_of } else { None });
        }
    }

    fn stmt(&mut self, stmt: &'a Stmt, value_of: Option<&'a Expr>) {
        let span = stmt.span;
        let label = self.pending_label.take();
        match &stmt.kind {
            StmtKind::Expr(e) => match value_of {
                Some(block) => self.op(Op::BlockValue { block, value: e }, span),
                None => {
                    self.op(Op::Eval(e), span);
                    if never_returns(e) {
                        self.current = None;
                        self.noreturn = true;
                    }
                }
            },
            StmtKind::Let { bindings, init, destructure, managed, .. } => {
                let op = Op::Let { bindings, init: init.as_ref(), destructure: *destructure, managed: *managed };
                self.op(op, span);
            }
            StmtKind::If { cond, then, otherwise } => {
                self.op(Op::Eval(cond), cond.span);
                let head = self.here();
                let then_block = self.new_block();
                let after = self.new_block();
                self.edge(head, then_block, Edge::True);
                self.enter(then_block);
                self.stmts(then, value_of);
                self.flow_into(after, Edge::Next);
                match otherwise {
                    Some(otherwise) => {
                        let else_block = self.new_block();
                        self.edge(head, else_block, Edge::False);
                        self.enter(else_block);
                        self.stmts(otherwise, value_of);
                        self.flow_into(after, Edge::Next);
                    }
                    None => self.edge(head, after, Edge::False),
                }
                self.join(after);
            }
            StmtKind::Loop(l) => self.loop_stmt(l, label, span),
            StmtKind::Switch { subject, cases } => self.switch(subject.as_ref(), cases, label, value_of),
            StmtKind::Try(t) => self.try_stmt(t, value_of),
            StmtKind::Block(body) => self.stmts(body, value_of),
            StmtKind::Return(e) => {
                self.op(Op::Return(e.as_ref()), span);
                self.jump(1, 0);
            }
            StmtKind::Throw(e) => {
                self.op(Op::Throw(e.as_ref()), span);
                match self.handlers.last().cloned() {
                    Some(handlers) if !handlers.is_empty() => {
                        if let Some(current) = self.current.take() {
                            handlers.into_iter().for_each(|h| self.edge(current, h, Edge::Exception));
                        }
                    }
                    _ => self.jump(1, 0),
                }
            }
            StmtKind::Break(label) => self.break_or_continue(label.as_ref(), false),
            StmtKind::Continue(label) => self.break_or_continue(label.as_ref(), true),
            StmtKind::Goto(label) => {
                let target = self.label(label);
                self.jump(target, self.finallies.len());
            }
            StmtKind::Labeled(name, inner) => {
                let target = self.label(name);
                self.flow_into(target, Edge::Next);
                self.enter(target);
                if matches!(inner.kind, StmtKind::Loop(_) | StmtKind::Switch { .. }) {
                    self.pending_label = Some(name.clone());
                    self.stmt(inner, value_of);
                    self.pending_label = None;
                } else {
                    let after = self.new_block();
                    let finally_depth = self.finallies.len();
                    self.jumps.push(Jump {
                        label: Some(name.clone()),
                        only_labeled: true,
                        break_to: after,
                        continue_to: None,
                        finally_depth,
                    });
                    self.stmt(inner, value_of);
                    self.jumps.pop();
                    self.flow_into(after, Edge::Next);
                    self.join(after);
                }
            }
            StmtKind::Defer(e) => self.op(Op::Defer(e), span),
            StmtKind::OuterNames(_) | StmtKind::LocalFunction(_) => {}
        }
    }

    /// Continues at a join point, or stays unreachable if nothing flows into it.
    fn join(&mut self, block: BlockId) {
        let has_pred = self.cfg.blocks.iter().any(|b| b.succs.iter().any(|(s, _)| *s == block));
        if has_pred {
            self.enter(block);
        } else {
            self.current = None;
        }
    }

    fn label(&mut self, name: &Name) -> BlockId {
        if let Some(block) = self.labels.get(name) {
            return *block;
        }
        let block = self.new_block();
        self.labels.insert(name.clone(), block);
        block
    }

    fn break_or_continue(&mut self, label: Option<&Name>, is_continue: bool) {
        let target = self.jumps.iter().rev().find(|j| match label {
            Some(label) => j.label.as_ref() == Some(label),
            None => !j.only_labeled && (!is_continue || j.continue_to.is_some()),
        });
        let target = target.and_then(|j| {
            let block = if is_continue { j.continue_to } else { Some(j.break_to) };
            block.map(|b| (b, j.finally_depth))
        });
        match target {
            Some((block, depth)) => self.jump(block, depth),
            // Code inside a fragment: leave the function.
            None => self.jump(1, 0),
        }
    }

    fn loop_stmt(&mut self, l: &'a Loop, label: Option<Name>, span: Span) {
        self.stmts(&l.init, None);
        if let (LoopKind::ForEach, Some(iterable)) = (l.kind, &l.iterable) {
            // Evaluated once, before the first iteration.
            self.op(Op::Eval(iterable), iterable.span);
        }
        let head = self.new_block();
        let body = self.new_block();
        let after = self.new_block();
        let update = if l.update.is_empty() { None } else { Some(self.new_block()) };
        // `else` of a Python loop runs only without `break`.
        let done = if l.otherwise.is_empty() { after } else { self.new_block() };

        self.flow_into(if l.kind == LoopKind::DoWhile { body } else { head }, Edge::Next);
        self.enter(head);
        let holds = match &l.cond {
            Some(cond) => {
                self.op(Op::Eval(cond), cond.span);
                // `while False:` turns code off on purpose; only endless loops matter.
                constant_condition(cond).filter(|holds| *holds)
            }
            None if l.kind == LoopKind::ForEach => None,
            None => Some(true),
        };
        let test = self.here();
        self.edge(test, body, Edge::True);
        if holds != Some(true) {
            self.edge(test, done, Edge::False);
        }

        let continue_to = update.unwrap_or(head);
        self.jumps.push(Jump {
            label,
            only_labeled: false,
            break_to: after,
            continue_to: Some(continue_to),
            finally_depth: self.finallies.len(),
        });
        self.enter(body);
        if let Some(iterable) = &l.iterable {
            self.op(Op::Iterate { bindings: &l.bindings, iterable }, span);
        }
        self.stmts(&l.body, None);
        self.flow_into(continue_to, Edge::Next);
        self.jumps.pop();
        if let Some(update) = update {
            self.enter(update);
            l.update.iter().for_each(|u| self.op(Op::Eval(u), u.span));
            self.flow_into(head, Edge::Next);
        }
        if done != after {
            self.enter(done);
            self.stmts(&l.otherwise, None);
            self.flow_into(after, Edge::Next);
        }
        self.join(after);
    }

    fn switch(
        &mut self,
        subject: Option<&'a Expr>,
        cases: &'a [Case],
        label: Option<Name>,
        value_of: Option<&'a Expr>,
    ) {
        if let Some(subject) = subject {
            self.op(Op::Eval(subject), subject.span);
        }
        let head = self.here();
        let after = self.new_block();
        if self.switch_catches_break {
            self.jumps.push(Jump {
                label,
                only_labeled: false,
                break_to: after,
                continue_to: None,
                finally_depth: self.finallies.len(),
            });
        }
        let entries: Vec<BlockId> = cases.iter().map(|_| self.new_block()).collect();
        for (i, case) in cases.iter().enumerate() {
            self.edge(head, entries[i], Edge::Next);
            // Falling through from the previous case skips the labels, so a binding is
            // harmless there: such cases bind nothing.
            self.flow_into(entries[i], Edge::Next);
            self.enter(entries[i]);
            if let (false, Some(subject)) = (case.bindings.is_empty(), subject) {
                self.op(Op::Match { bindings: &case.bindings, subject }, case.span);
            }
            case.labels.iter().filter(|l| !l.is_literal()).for_each(|l| self.op(Op::Eval(l), l.span));
            if let Some(guard) = &case.guard {
                self.op(Op::Eval(guard), guard.span);
                let test = self.here();
                let inner = self.new_block();
                self.edge(test, inner, Edge::True);
                self.edge(test, *entries.get(i + 1).unwrap_or(&after), Edge::False);
                self.enter(inner);
            }
            self.stmts(&case.body, value_of);
            if !case.falls_through || i + 1 == cases.len() {
                self.flow_into(after, Edge::Next);
            }
        }
        if self.switch_catches_break {
            self.jumps.pop();
        }
        if !cases.iter().any(|c| c.is_default) {
            self.edge(head, after, Edge::Next);
        }
        self.join(after);
    }

    fn try_stmt(&mut self, t: &'a Try, value_of: Option<&'a Expr>) {
        self.stmts(&t.resources, None);
        let before = self.here();
        let after = self.new_block();
        let depth = self.finallies.len();
        if t.finally.is_some() {
            let entry = self.new_block();
            self.finallies.push(Finally { entry, targets: Vec::new() });
        }
        let catches: Vec<BlockId> = t.catches.iter().map(|_| self.new_block()).collect();

        let body = self.new_block();
        self.flow_into(body, Edge::Next);
        self.enter(body);
        self.handlers.push(catches.clone());
        let first = body;
        self.stmts(&t.body, if t.otherwise.is_empty() { value_of } else { None });
        self.handlers.pop();
        let last = self.cfg.blocks.len();
        self.stmts(&t.otherwise, value_of);
        self.leave_try(after, depth);

        // Any statement of the body may throw, also before it had an effect.
        for block in std::iter::once(before).chain(first..last) {
            for catch in &catches {
                self.edge(block, *catch, Edge::Exception);
            }
            if t.finally.is_some() && catches.is_empty() {
                self.route(block, 1, 0, depth + 1, Edge::Exception);
            }
        }
        for (catch, entry) in t.catches.iter().zip(catches) {
            self.enter(entry);
            if let Some(binding) = &catch.binding {
                self.op(Op::Catch(binding), catch.span);
            }
            self.stmts(&catch.body, value_of);
            self.leave_try(after, depth);
        }

        if let Some(body) = &t.finally {
            let Finally { entry, targets } = self.finallies.pop().expect("pushed above");
            self.enter(entry);
            self.stmts(body, None);
            if let Some(end) = self.current.take() {
                for (target, target_depth) in targets {
                    self.route(end, target, target_depth, depth, Edge::Next);
                }
            }
        }
        self.join(after);
    }

    fn leave_try(&mut self, after: BlockId, depth: usize) {
        self.jump(after, depth);
    }
}
