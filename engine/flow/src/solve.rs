//! Forward data-flow solver.

use crate::cfg::{BlockId, Cfg, Edge, Op};
use codeforge_core::Span;
use codeforge_ir::Expr;

pub trait ForwardAnalysis<'a> {
    type State: Clone;

    fn entry(&mut self) -> Self::State;

    fn transfer(&mut self, op: &Op<'a>, span: Span, state: &mut Self::State);

    /// Adjusts the state for one outgoing edge. `cond` is the expression evaluated last.
    fn refine(&mut self, _cond: &'a Expr, _edge: Edge, _state: &mut Self::State) {}

    /// Drops what no code from the start of `to` on can use.
    fn forget(&self, _to: BlockId, _state: &mut Self::State) {}

    /// Merges `from` into `into`; returns whether `into` changed.
    fn join(&mut self, into: &mut Self::State, from: &Self::State) -> bool;
}

/// Runs to a fixed point and returns the state at the start of each reachable block.
pub fn solve_forward<'a, A: ForwardAnalysis<'a>>(cfg: &Cfg<'a>, analysis: &mut A) -> Vec<Option<A::State>> {
    let order = cfg.reverse_postorder();
    let mut rank = vec![usize::MAX; cfg.blocks.len()];
    for (i, block) in order.iter().enumerate() {
        rank[*block] = i;
    }
    let mut states: Vec<Option<A::State>> = vec![None; cfg.blocks.len()];
    states[cfg.entry] = Some(analysis.entry());
    // Ordered by rank, so that the result does not depend on insertion order.
    let mut work = std::collections::BTreeSet::from([0]);
    // All lattices here are finite; the bound only guards against a non-monotone transfer.
    let mut budget = cfg.blocks.len() * 200 + 1000;
    while let Some(next) = work.pop_first() {
        let id: BlockId = order[next];
        let Some(mut state) = states[id].clone() else { continue };
        for (op, span) in &cfg.blocks[id].ops {
            analysis.transfer(op, *span, &mut state);
        }
        let cond = match cfg.blocks[id].ops.last() {
            Some((Op::Eval(e), _)) => Some(*e),
            _ => None,
        };
        for (succ, edge) in &cfg.blocks[id].succs {
            let mut out = state.clone();
            if let (Some(cond), Edge::True | Edge::False) = (cond, edge) {
                analysis.refine(cond, *edge, &mut out);
            }
            analysis.forget(*succ, &mut out);
            let changed = match &mut states[*succ] {
                Some(existing) => analysis.join(existing, &out),
                slot => {
                    *slot = Some(out);
                    true
                }
            };
            if changed {
                work.insert(rank[*succ]);
            }
        }
        budget -= 1;
        if budget == 0 {
            break;
        }
    }
    states
}
