//! Candidate source parameters inferred from uses of incoming machine values.
use crate::ir::{Abi, Expr, IrBlock, Term};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Parameter {
    pub register: String,
    pub observed_bits: u16,
    pub address_operand: bool,
    pub evidence: BTreeSet<u64>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Signature {
    pub parameters: Vec<Parameter>,
    pub candidate_result_register: String,
    pub provenance: String,
}
pub fn signature(blocks: &[IrBlock], abi: &Abi) -> Signature {
    fn visit(
        e: &Expr,
        width: u16,
        addr: bool,
        pc: u64,
        abi: &Abi,
        params: &mut BTreeMap<String, Parameter>,
    ) {
        match &e.term {
            Term::Value(v) => {
                if let Some(r) = v.strip_suffix("_in")
                    && abi.args.contains(&r)
                {
                    let p = params.entry(r.into()).or_insert_with(|| Parameter {
                        register: r.into(),
                        observed_bits: 0,
                        address_operand: false,
                        evidence: BTreeSet::new(),
                    });
                    p.observed_bits = p.observed_bits.max(e.bits.min(width));
                    p.address_operand |= addr;
                    p.evidence.insert(pc);
                }
            }
            Term::Apply(op, args) => {
                for (i, arg) in args.iter().enumerate() {
                    let w = if op == "trunc" { e.bits } else { arg.bits };
                    let pointer = (matches!(op.as_str(), "load" | "store") && i == 1)
                        || (addr && matches!(op.as_str(), "add" | "sub") && i == 0);
                    visit(arg, w, pointer, pc, abi, params);
                }
            }
            _ => {}
        }
    }
    let mut params = BTreeMap::new();
    for n in blocks.iter().flat_map(|b| &b.nodes) {
        if !matches!(
            n.kind.as_str(),
            "return" | "phi" | "opaque" | "call" | "call_if" | "opaque_if"
        ) {
            visit(&n.expr, n.expr.bits, false, n.sources[0], abi, &mut params);
        }
    }
    Signature {
        parameters: abi.args.iter().filter_map(|r| params.remove(*r)).collect(),
        candidate_result_register: abi.ret.into(),
        provenance: "ABI and incoming register use (inferred)".into(),
    }
}
