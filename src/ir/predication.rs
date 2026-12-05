//! AArch32 conditional execution. The false arm retains the incoming machine state.
use super::{Context, Expr, Node, raw_node, scalar};
use crate::{
    arm::Condition,
    decode::{Flow, Instruction},
};

pub(super) fn lift(i: &Instruction, c: &Context, cc: Condition) -> Vec<Node> {
    let predicate = Expr::op(cc.test(), 1, vec![Expr::reg("flags", 0)]);
    let opcode = i.arm_opcode();

    if i.flow == Flow::Call {
        let mut node = raw_node(i, 0, "call_if", None, predicate);
        node.text = Some(
            i.relocation
                .clone()
                .or_else(|| i.target.map(|a| format!("sub_{a:x}")))
                .unwrap_or_else(|| i.arguments.clone()),
        );
        return vec![node];
    }
    if i.flow == Flow::Conditional && matches!(opcode, "b" | "bx") {
        return vec![raw_node(i, 0, "branch", None, predicate)];
    }
    if i.flow == Flow::Next
        && let Some(nodes) = scalar(i, c, opcode)
        && nodes.iter().all(|n| n.dest.is_some())
        && (!i.writes_flags || nodes.iter().any(|n| n.dest.as_deref() == Some("flags")))
    {
        // Sample the guard before any flag-producing node from this instruction.
        let mut out = Vec::new();
        let guard = if nodes.len() > 1 {
            out.push(raw_node(
                i,
                0,
                "assign",
                Some("arm_predicate".into()),
                predicate,
            ));
            Expr::reg("arm_predicate", 1)
        } else {
            predicate
        };
        for mut n in nodes {
            let prior = Expr::reg(n.dest.as_deref().unwrap(), n.expr.bits);
            n.id = format!("i{:x}_{}", i.address, out.len());
            n.expr = Expr::op("when", n.expr.bits, vec![guard.clone(), n.expr, prior]);
            out.push(n);
        }
        return out;
    }
    let mut out = Vec::new();
    let conditional_branch = i.flow == Flow::Conditional;
    let guard = if conditional_branch {
        out.push(raw_node(
            i,
            0,
            "assign",
            Some("arm_predicate".into()),
            predicate,
        ));
        Expr::reg("arm_predicate", 1)
    } else {
        predicate
    };
    let mut effect = raw_node(i, out.len(), "opaque_if", None, guard.clone());
    effect.text = Some(format!("{} {}", i.mnemonic, i.arguments));
    out.push(effect);
    if conditional_branch {
        // The opaque operation also clobbers tracked machine registers. A condition
        // local to the instruction is not architectural state.
        out.push(raw_node(i, out.len(), "branch", None, guard));
    }
    out
}
