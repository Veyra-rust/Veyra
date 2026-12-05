use crate::{
    frame,
    ir::{Expr, Node, Program, Term, fp_abi::low_input},
};
use std::collections::{BTreeMap, BTreeSet};

type Lane = (Expr, Vec<u64>, Vec<String>);
type Rewrites = BTreeMap<(String, u16), Lane>;

fn projected_lane<'a>(
    input: &'a Expr,
    bits: u16,
    defs: &BTreeMap<&str, &'a Node>,
    offsets: &BTreeMap<String, frame::Offset>,
    calls: &BTreeMap<&str, (&Node, i64)>,
    external_stores: &BTreeSet<&str>,
) -> Lane {
    let mut value = input;
    let mut trace = vec![];
    for _ in 0..32 {
        if let Some(low) = low_input(value, bits) {
            value = low;
            continue;
        }
        let Term::Value(id) = &value.term else { break };
        let Some(&n) = defs.get(id.as_str()) else {
            break;
        };
        // Before copy propagation a join can give a new SSA name to a lane
        // preserved on every incoming edge. Keep the reaching copy in its trace.
        if n.kind == "phi"
            && let Term::Apply(op, arms) = &n.expr.term
            && op == "phi"
            && let Some(first) = arms.first()
            && arms.iter().all(|a| a == first)
        {
            trace.push(n);
            value = first;
            continue;
        }
        if n.kind != "assign" {
            break;
        }
        if let Some(low) = low_input(&n.expr, bits) {
            if matches!(&low.term, Term::Apply(op,_) if op=="load") {
                let saved = frame::stored_value_outside(low, defs, offsets, external_stores)
                    .or_else(|| {
                        let Term::Apply(_, args) = &low.term else {
                            return None;
                        };
                        let Term::Value(token) = &args[0].term else {
                            return None;
                        };
                        let &(call, sp) = calls.get(token.as_str())?;
                        let frame::Offset::Known(off) = frame::affine(&args[1], offsets, "sp_in")
                        else {
                            return None;
                        };
                        if off < sp {
                            return None;
                        } // The callee can overwrite memory below call SP.
                        let Term::Apply(_, inputs) = &call.expr.term else {
                            return None;
                        };
                        let before = Expr {
                            bits: low.bits,
                            term: Term::Apply(
                                "load".into(),
                                vec![inputs[0].clone(), args[1].clone()],
                            ),
                        };
                        frame::stored_value_outside(&before, defs, offsets, external_stores)
                    });
                let Some((stored, store)) = saved else {
                    break;
                };
                if stored.bits < bits {
                    break;
                }
                trace.push(store);
                value = stored;
            } else {
                value = low;
            }
        } else if matches!(n.expr.term, Term::Value(_)) {
            value = &n.expr;
        } else {
            break;
        }
        trace.push(n);
    }
    let sites = trace
        .iter()
        .flat_map(|n| n.sources.iter().copied())
        .collect();
    let ids = trace.iter().map(|n| n.id.clone()).collect();
    (value.clone().cast(bits), sites, ids)
}

/// These rewrites are used only by the default pseudocode view. A raw vector
/// use still sees its enclosing 128 bits. Only low-lane reads take shortcuts.
pub(crate) fn project(p: &mut Program) {
    if !p
        .blocks
        .iter()
        .flat_map(|b| &b.nodes)
        .any(|n| n.kind == "fp_eval")
        && p.signature.fp_result_bits.is_none()
        && p.signature.result_lanes.is_empty()
        && p.signature
            .parameters
            .iter()
            .all(|a| !a.register.starts_with('v'))
    {
        return;
    }
    let defs: BTreeMap<_, _> = p
        .blocks
        .iter()
        .flat_map(|b| &b.nodes)
        .filter_map(|n| Some((n.dest.as_deref()?, n)))
        .collect();
    let offsets = frame::offsets(&p.blocks, "sp_in");
    // Cross a call only for an unescaped caller frame and a declared register-only
    // interface. The original memory SSA remains authoritative for other loads.
    let mut calls = BTreeMap::new();
    let nodes = || p.blocks.iter().flat_map(|b| &b.nodes);
    if nodes().any(|n| n.call.as_ref().is_some_and(|c| c.indirect_target.is_some()))
        && nodes().all(|n| {
            !matches!(n.kind.as_str(), "opaque" | "opaque_if" | "call_if")
                && (n.kind != "call"
                    || n.call.as_ref().is_some_and(|c| {
                        c.prototype.complete && c.prototype.register_arguments_only
                    }))
                && (n
                    .dest
                    .as_ref()
                    .is_some_and(|s| matches!(offsets.get(s), Some(frame::Offset::Known(_))))
                    || super::frame_view::safe_expr(&n.expr, &offsets))
        })
    {
        for n in p.blocks.iter().flat_map(|b| &b.nodes) {
            if let Some(sp) = n.call.as_ref().and_then(|c| c.stack_pointer.as_ref())
                && let frame::Offset::Known(off) = frame::affine(sp, &offsets, "sp_in")
                && let Some(token) = n.outputs.iter().find(|s| s.starts_with("memory_"))
            {
                calls.insert(token.as_str(), (n, off));
            }
        }
    }
    let external_stores = crate::ir::object_args::caller_field_stores(&p.object_parameters);
    let mut lanes = BTreeMap::new();
    for n in p.blocks.iter().flat_map(|b| &b.nodes) {
        n.expr.walk(&mut |e| {
            let Term::Apply(op, a) = &e.term else { return };
            if op != "trunc" || !matches!(e.bits, 32 | 64) || a[0].bits != 128 {
                return;
            }
            if let Term::Value(v) = &a[0].term {
                lanes.entry((v.clone(), e.bits)).or_insert_with(|| {
                    projected_lane(&a[0], e.bits, &defs, &offsets, &calls, &external_stores)
                });
            }
        });
    }
    fn rewrite(e: &mut Expr, lanes: &Rewrites, sites: &mut Vec<u64>, ids: &mut Vec<String>) {
        if let Term::Apply(op, a) = &mut e.term {
            if op == "trunc"
                && let Term::Value(v) = &a[0].term
                && let Some((value, trace, origins)) = lanes.get(&(v.clone(), e.bits))
            {
                *e = value.clone();
                sites.extend(trace);
                ids.extend(origins.iter().cloned());
                return;
            }
            for arg in a {
                rewrite(arg, lanes, sites, ids);
            }
        }
    }
    // An opaque machine-state consumer may observe FPSR. Keep the complete
    // event in that case. The IR command always uses the architectural event.
    let show_numeric = p.blocks.iter().flat_map(|b| &b.nodes).all(|n| {
        if n.kind=="fp_eval" {
            return matches!(&n.expr.term, Term::Apply(op,a) if (a.len()==4 && operator(op).is_some()) || (a.len()==3 && conversion(op).is_some()));
        }
        if matches!(n.kind.as_str(), "fp_status" | "phi") {
            return true;
        }
        let mut reads_status = false;
        n.expr.walk(&mut |e| {
            if matches!(&e.term,Term::Value(v) if v.starts_with("fpsr_")) {
                reads_status = true;
            }
        });
        !reads_status
    });
    for n in p.blocks.iter_mut().flat_map(|b| &mut b.nodes) {
        rewrite(&mut n.expr, &lanes, &mut n.sources, &mut n.origins);
        n.sources.sort_unstable();
        n.sources.dedup();
        n.origins.sort();
        n.origins.dedup();
        if show_numeric {
            if n.kind == "fp_eval"
                && let Term::Apply(op, a) = &mut n.expr.term
            {
                n.kind = "numeric_fp".into();
                n.expr.bits = conversion(op).map_or(a[2].bits, |(_, w)| w);
                a.drain(..2);
            } else if n.kind == "fp_status" {
                n.kind = "assign".into();
            }
        }
    }
}

pub(super) fn operator(op: &str) -> Option<&'static str> {
    Some(match op {
        "aarch64_add_f32" | "aarch64_add_f64" => "+",
        "aarch64_sub_f32" | "aarch64_sub_f64" => "-",
        "aarch64_mul_f32" | "aarch64_mul_f64" => "*",
        "aarch64_div_f32" | "aarch64_div_f64" => "/",
        _ => return None,
    })
}

pub(super) fn conversion(op: &str) -> Option<(bool, u16)> {
    let (kind, width) = op.strip_prefix("aarch64_")?.split_once("_f")?;
    matches!(kind, "fcvt" | "scvtf").then_some((kind == "fcvt", width.parse().ok()?))
}
