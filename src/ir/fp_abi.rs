//! Low-lane observations for the scalar AAPCS64 register convention.
use super::{Expr, IrBlock, Node, Term};
use crate::{
    frame::{self, Offset},
    returns::{CallerUse, UseKind},
    types::{Parameter, Signature},
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Source<'a> {
    Input(&'a str),
    Call(u64, &'a str, Option<u16>),
    Arithmetic(u16),
    Unknown,
}
struct Lanes<'a> {
    defs: BTreeMap<&'a str, &'a Node>,
    offsets: BTreeMap<String, Offset>,
}
impl<'a> Lanes<'a> {
    fn new(blocks: &'a [IrBlock]) -> Self {
        let mut defs = BTreeMap::new();
        for n in blocks.iter().flat_map(|b| &b.nodes) {
            for d in n.dest.iter().chain(&n.outputs) {
                defs.insert(d.as_str(), n);
            }
        }
        Self {
            defs,
            offsets: frame::offsets(blocks, "sp_in"),
        }
    }

    // Traverse only bit-preserving copies, lane projections, joins and exact
    // private stack stores. Treat other arithmetic and unknown effects as boundaries.
    fn sources(&self, value: &'a Expr, bits: u16) -> BTreeSet<Source<'a>> {
        let mut result = BTreeSet::new();
        let mut work = vec![value];
        let mut seen = BTreeSet::new();
        let mut remaining = 256usize;
        while let Some(e) = work.pop() {
            if remaining == 0 {
                result.insert(Source::Unknown);
                break;
            }
            remaining -= 1;
            if e.bits < bits {
                result.insert(Source::Unknown);
                continue;
            }
            match &e.term {
                Term::Value(v) if seen.insert(v.as_str()) => match self.defs.get(v.as_str()) {
                    Some(n) if n.dest.as_ref() == Some(v) => work.push(&n.expr),
                    Some(n) if n.kind == "call" => {
                        if let Some((reg, _)) = v.split_once('_')
                            && matches!(reg, "v0" | "v1" | "v2" | "v3")
                        {
                            let bits = n.call.as_ref().and_then(|c| {
                                c.result_members
                                    .iter()
                                    .find(|m| m.ssa == *v)
                                    .map(|m| m.lane.bits)
                                    .or_else(|| {
                                        (reg == "v0")
                                            .then(|| c.prototype.fp_result_bits())
                                            .flatten()
                                    })
                            });
                            result.insert(Source::Call(n.sources[0], reg, bits));
                        } else {
                            result.insert(Source::Unknown);
                        }
                    }
                    None if v.ends_with("_in") => {
                        result.insert(Source::Input(v));
                    }
                    _ => {
                        result.insert(Source::Unknown);
                    }
                },
                Term::Value(_) => {}
                Term::Apply(op, a) if matches!(op.as_str(), "trunc" | "zext") => work.push(&a[0]),
                Term::Apply(op, a) if op == "phi" => work.extend(a),
                Term::Apply(op, a) if op == "insert_low" => work.push(&a[1]),
                Term::Apply(op, a) if op == "arm_scalar_fp_write" => work.push(&a[2]),
                Term::Apply(op, _) if op == "fp_result" => {
                    result.insert(Source::Arithmetic(e.bits));
                }
                Term::Apply(op, a) if op == "load" => {
                    let Offset::Known(at) = frame::affine(&a[1], &self.offsets, "sp_in") else {
                        result.insert(Source::Unknown);
                        continue;
                    };
                    if at >= 0 || !self.stack_values(&a[0], at, e.bits, &mut work, &mut remaining) {
                        result.insert(Source::Unknown);
                    }
                }
                _ => {
                    result.insert(Source::Unknown);
                }
            }
        }
        result
    }

    fn stack_values(
        &self,
        token: &'a Expr,
        at: i64,
        width: u16,
        values: &mut Vec<&'a Expr>,
        budget: &mut usize,
    ) -> bool {
        let mut tokens = vec![token];
        let mut seen = BTreeSet::new();
        while let Some(t) = tokens.pop() {
            if *budget == 0 {
                return false;
            }
            *budget -= 1;
            let Term::Value(v) = &t.term else {
                return false;
            };
            if !seen.insert(v) {
                continue;
            }
            let Some(node) = self.defs.get(v.as_str()) else {
                return false;
            };
            let Term::Apply(op, a) = &node.expr.term else {
                return false;
            };
            if node.kind == "phi" && op == "phi" {
                tokens.extend(a);
                continue;
            }
            if op != "store" {
                return false;
            }
            let Offset::Known(dst) = frame::affine(&a[1], &self.offsets, "sp_in") else {
                return false;
            };
            if at == dst && width == a[2].bits {
                values.push(&a[2]);
                continue;
            }
            if i128::from(at) < i128::from(dst) + i128::from(a[2].bits.div_ceil(8))
                && i128::from(dst) < i128::from(at) + i128::from(width.div_ceil(8))
            {
                return false;
            }
            tokens.push(&a[0]);
        }
        true
    }

    // A join is harmless only if every reaching integer definition is still
    // the incoming register or an unspecified clobber of a floating-point call.
    fn competing_integer(&self, initial: &'a Expr) -> bool {
        let mut work = vec![initial];
        let mut seen = BTreeSet::new();
        while let Some(e) = work.pop() {
            let Term::Value(v) = &e.term else {
                return true;
            };
            if v == "x0_in" || !seen.insert(v) {
                continue;
            }
            if seen.len() > 256 {
                return true;
            }
            let Some(n) = self.defs.get(v.as_str()) else {
                return true;
            };
            if n.kind == "call"
                && n.call
                    .as_ref()
                    .is_none_or(|c| c.result_ssa.as_ref() != Some(v))
            {
                continue;
            }
            if n.kind == "phi"
                && let Term::Apply(op, a) = &n.expr.term
                && op == "phi"
            {
                work.extend(a);
            } else if n.kind == "assign" && matches!(n.expr.term, Term::Value(_)) {
                work.push(&n.expr);
            } else {
                return true;
            }
        }
        false
    }
    fn scalar_write(&self, e: &Expr, bits: u16) -> Option<u64> {
        let Term::Value(v) = &e.term else { return None };
        let n = self.defs.get(v.as_str())?;
        let Term::Apply(op, a) = &n.expr.term else {
            return None;
        };
        (n.kind == "assign" && op == "zext" && a[0].bits == bits).then_some(n.sources[0])
    }

    fn observations(
        &self,
        blocks: &'a [IrBlock],
        return_bits: Option<u16>,
        include_stores: bool,
        mut observe: impl FnMut(Source<'a>, u16, &Node, UseKind),
    ) {
        for n in blocks.iter().flat_map(|b| &b.nodes) {
            let mut read = |e, bits, kind| {
                for source in self.sources(e, bits) {
                    observe(source, bits, n, kind);
                }
            };
            if n.kind == "fp_eval"
                && let Term::Apply(_, a) = &n.expr.term
            {
                for arg in a.iter().skip(2) {
                    read(arg, arg.bits, UseKind::Operand);
                }
            } else if include_stores
                && n.kind == "store"
                && let Term::Apply(op, a) = &n.expr.term
                && op == "store"
                && matches!(a[2].bits, 32 | 64)
            {
                read(&a[2], a[2].bits, UseKind::Operand);
            } else if let (Some(call), Term::Apply(_, a)) = (&n.call, &n.expr.term) {
                for p in &call.prototype.parameters {
                    if p.register.starts_with('v') {
                        read(&a[1 + p.position], p.bits, UseKind::CallArgument);
                    }
                }
            } else if n.kind == "return"
                && let Term::Apply(op, values) = &n.expr.term
                && matches!(op.as_str(), "hfa_return" | "observed_fp_lanes")
            {
                for e in values {
                    read(e, e.bits, UseKind::DeclaredReturn);
                }
            } else if n.kind == "return"
                && let Some(bits) = return_bits
            {
                read(&n.expr, bits, UseKind::DeclaredReturn);
            }
        }
    }
}

pub(super) fn analyze(
    blocks: &[IrBlock],
    sig: &mut Signature,
    declared: Option<u16>,
    caller: &[CallerUse],
) {
    if sig.result_lanes.is_empty()
        && declared.is_none()
        && caller.is_empty()
        && !blocks.iter().flat_map(|b| &b.nodes).any(|n| {
            n.kind == "fp_eval"
                || n.dest.as_deref().is_some_and(|v| v.starts_with("v0_"))
                || n.call.as_ref().is_some_and(|c| {
                    c.prototype.fp_result_bits().is_some()
                        || c.prototype
                            .parameters
                            .iter()
                            .any(|p| p.register.starts_with('v'))
                })
        })
    {
        return;
    }
    let lanes = Lanes::new(blocks);
    let mut parameters = BTreeMap::new();
    lanes.observations(blocks, declared, false, |src, bits, node, _| {
        let Source::Input(name) = src else { return };
        let Some(reg) = name.strip_suffix("_in") else {
            return;
        };
        if !matches!(reg, "v0" | "v1" | "v2" | "v3" | "v4" | "v5" | "v6" | "v7") {
            return;
        }
        let p = parameters.entry(reg).or_insert_with(|| Parameter {
            register: reg.to_owned(),
            observed_bits: bits,
            address_operand: false,
            evidence: BTreeSet::new(),
        });
        p.observed_bits = p.observed_bits.max(bits);
        p.evidence.insert(node.sources[0]);
    });
    let exits: Vec<_> = blocks
        .iter()
        .flat_map(|b| &b.nodes)
        .filter(|n| n.kind == "return")
        .collect();
    sig.fp_result_bits = declared.or_else(|| {
        [32, 64].into_iter().find(|&bits| {
            !exits.is_empty()
                && exits.iter().all(|n| {
                    let Term::Apply(op, a) = &n.expr.term else {
                        return false;
                    };
                    if op != "abi_return_candidates" {
                        return false;
                    }
                    // A separate computed integer value at the same exit leaves two candidates.
                    if lanes.competing_integer(&a[0]) {
                        return false;
                    }
                    let src = lanes.sources(&a[1], bits);
                    !src.is_empty()
                        && src.iter().all(|s| match s {
                            Source::Call(_, _, Some(w)) | Source::Arithmetic(w) => *w == bits,
                            Source::Input("v0_in") => {
                                lanes.scalar_write(&a[1], bits).is_some()
                                    || (!caller.is_empty()
                                        && caller.iter().all(|u| u.observed_bits == bits))
                            }
                            _ => false,
                        })
                })
        })
    });
    if let Some(bits) = sig.fp_result_bits {
        sig.candidate_result_register = crate::calls::view("v0", bits);
        for n in exits {
            if let Term::Apply(op, a) = &n.expr.term
                && op == "abi_return_candidates"
                && let Some(pc) = lanes.scalar_write(&a[1], bits)
                && lanes.sources(&a[1], bits) == BTreeSet::from([Source::Input("v0_in")])
            {
                parameters
                    .entry("v0")
                    .or_insert_with(|| Parameter {
                        register: "v0".into(),
                        observed_bits: bits,
                        address_operand: false,
                        evidence: BTreeSet::new(),
                    })
                    .evidence
                    .insert(pc);
            }
        }
    }
    sig.source_order_unknown = !parameters.is_empty() && !sig.parameters.is_empty();
    sig.parameters.extend(parameters.into_values());
}

pub(crate) fn caller_uses(
    caller: u64,
    p: &super::Program,
    calls: &BTreeSet<u64>,
) -> BTreeSet<CallerUse> {
    let mut uses = BTreeSet::new();
    let declared = p.declaration.as_ref().and_then(|d| d.fp_result_bits());
    if p.signature.result_lanes.is_empty()
        && declared.is_none()
        && !p.blocks.iter().flat_map(|b| &b.nodes).any(|n| {
            matches!(n.kind.as_str(), "fp_eval" | "store")
                || n.call.as_ref().is_some_and(|c| {
                    c.prototype
                        .parameters
                        .iter()
                        .any(|p| p.register.starts_with('v'))
                })
        })
    {
        return uses;
    }
    Lanes::new(&p.blocks).observations(&p.blocks, declared, true, |src, bits, n, kind| {
        if let Source::Call(pc, reg, _) = src
            && calls.contains(&pc)
        {
            uses.insert(CallerUse {
                register: Some(reg.to_owned()),
                caller,
                kind,
                call_instruction: pc,
                use_instruction: n.sources[0],
                observed_bits: bits,
            });
        }
    });
    uses
}

pub(crate) fn low_input(e: &Expr, bits: u16) -> Option<&Expr> {
    let Term::Apply(op, a) = &e.term else {
        return None;
    };
    let low = match op.as_str() {
        "trunc" | "zext" => a.first()?,
        "arm_scalar_fp_write" | "insert_low" => a.last()?,
        _ => return None,
    };
    (bits <= e.bits && bits <= low.bits).then_some(low)
}

// Multiple consumed SIMD result lanes provide machine evidence only. The
// caller cannot recover source field names or aggregate grouping from this.
pub(crate) fn observed_lanes(uses: &[CallerUse]) -> Vec<crate::calls::Lane> {
    let mut widths = BTreeMap::<usize, u16>::new();
    for u in uses {
        if let Some(index) = u
            .register
            .as_deref()
            .and_then(|r| r.strip_prefix('v'))
            .and_then(|s| s.parse::<usize>().ok())
            && index < 4
            && matches!(u.observed_bits, 32 | 64)
        {
            let w = widths.entry(index).or_default();
            *w = (*w).max(u.observed_bits);
        }
    }
    if widths.keys().all(|i| *i == 0) {
        return vec![];
    }
    widths
        .into_iter()
        .map(|(i, bits)| crate::calls::Lane::new(i, bits, None, None))
        .collect()
}
