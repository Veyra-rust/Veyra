//! Candidate source parameters inferred from uses of incoming machine values.
use crate::{
    frame::Frame,
    ir::{Abi, Expr, IrBlock, Term},
};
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
pub struct StackParameter {
    pub entry_sp_offset: i64,
    pub observed_bits: u16,
    pub evidence: BTreeSet<u64>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Signature {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub result_lanes: Vec<crate::calls::Lane>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fp_result_bits: Option<u16>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub source_order_unknown: bool,
    pub parameters: Vec<Parameter>,
    #[serde(default)]
    pub stack_parameter_candidates: Vec<StackParameter>,
    pub candidate_result_register: String,
    pub provenance: String,
}
pub fn signature(blocks: &[IrBlock], abi: &Abi) -> Signature {
    let frame = stack_rule(abi)
        .map(|(arch, _)| crate::frame::recover(blocks, arch))
        .unwrap_or_default();
    signature_with_frame(blocks, abi, &frame)
}

fn stack_rule(abi: &Abi) -> Option<(&'static str, i64)> {
    Some(match abi.name {
        "x86 stack ABI (variant unknown)" => ("x86", 4),
        "Microsoft x64" => ("x86-64", 40),
        "System V AMD64" => ("x86-64", 8),
        "AAPCS64 integer registers" => ("arm64", 0),
        "AAPCS32 integer registers" => ("arm32", 0),
        _ => return None,
    })
}

fn stack_parameters(frame: &Frame, abi: &Abi) -> Vec<StackParameter> {
    let Some((_, first)) = stack_rule(abi) else {
        return Vec::new();
    };
    // Slots are sorted by entry-relative offset. Merge writes once so a narrow
    // store anywhere in a wider incoming read excludes that candidate.
    let end = |offset: i64, bits: u16| i128::from(offset) + i128::from(bits.div_ceil(8));
    let mut written: Vec<(i128, i128)> = Vec::new();
    for slot in frame.slots.iter().filter(|s| !s.writes.is_empty()) {
        let start = i128::from(slot.offset);
        let stop = end(slot.offset, slot.bits);
        if let Some(last) = written.last_mut()
            && last.1 >= start
        {
            last.1 = last.1.max(stop);
        } else {
            written.push((start, stop));
        }
    }
    frame
        .slots
        .iter()
        .filter(|s| s.offset >= first && !s.reads.is_empty())
        .filter(|s| {
            let next = written.partition_point(|&(_, stop)| stop <= i128::from(s.offset));
            written
                .get(next)
                .is_none_or(|&(start, _)| start >= end(s.offset, s.bits))
        })
        .map(|s| StackParameter {
            entry_sp_offset: s.offset,
            observed_bits: s.bits,
            evidence: s.reads.clone(),
        })
        .collect()
}

pub(crate) fn signature_with_frame(blocks: &[IrBlock], abi: &Abi, frame: &Frame) -> Signature {
    // A phi is created for every tracked register at a join. Count an incoming
    // register only when the merged value is subsequently consumed.
    let mut users: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for n in blocks
        .iter()
        .flat_map(|b| &b.nodes)
        .filter(|n| n.kind == "phi")
    {
        if let (Some(dest), Term::Apply(op, inputs)) = (n.dest.as_deref(), &n.expr.term)
            && op == "phi"
        {
            for input in inputs {
                if let Term::Value(v) = &input.term {
                    users.entry(v).or_default().push(dest);
                }
            }
        }
    }
    let mut incoming = BTreeMap::<String, Vec<&str>>::new();
    for &reg in abi.args {
        let entry = format!("{reg}_in");
        let mut work = users.get(entry.as_str()).cloned().unwrap_or_default();
        let mut seen = BTreeSet::new();
        while let Some(phi) = work.pop() {
            if seen.insert(phi) {
                incoming.entry(phi.into()).or_default().push(reg);
                if let Some(next) = users.get(phi) {
                    work.extend(next);
                }
            }
        }
        incoming.insert(entry, vec![reg]);
    }
    fn visit(
        e: &Expr,
        width: u16,
        addr: bool,
        pc: u64,
        incoming: &BTreeMap<String, Vec<&str>>,
        params: &mut BTreeMap<String, Parameter>,
    ) {
        match &e.term {
            Term::Value(v) => {
                for &r in incoming.get(v).into_iter().flatten() {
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
                    visit(
                        arg,
                        w,
                        pointer || (addr && op == "trunc"),
                        pc,
                        incoming,
                        params,
                    );
                }
            }
            _ => {}
        }
    }
    let mut params = BTreeMap::new();
    for n in blocks.iter().flat_map(|b| &b.nodes) {
        if let Some(call) = &n.call
            && let Term::Apply(_, operands) = &n.expr.term
        {
            for arg in &call.prototype.parameters {
                visit(
                    &operands[1 + arg.position],
                    arg.bits,
                    arg.pointer,
                    n.sources[0],
                    &incoming,
                    &mut params,
                );
            }
        } else if !matches!(
            n.kind.as_str(),
            "return" | "phi" | "opaque" | "call" | "call_if" | "opaque_if"
        ) {
            visit(
                &n.expr,
                n.expr.bits,
                false,
                n.sources[0],
                &incoming,
                &mut params,
            );
        }
    }
    Signature {
        result_lanes: vec![],
        fp_result_bits: None,
        source_order_unknown: false,
        stack_parameter_candidates: stack_parameters(frame, abi),
        parameters: abi.args.iter().filter_map(|r| params.remove(*r)).collect(),
        candidate_result_register: abi.ret.into(),
        provenance: "ABI and incoming register or stack use (inferred)".into(),
    }
}
