//! Machine observations at AArch64 Mach-O exits, independent of source declarations.
use crate::{
    calls::{Interfaces, Scalar},
    frame::{self, Frame, Offset},
    ir::{Expr, IrBlock, Node, Term},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    IndirectStorage,
    UnchangedInput,
    Computed,
    ForwardedCallResult,
    BranchCondition,
    Unknown,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MemberValue {
    #[serde(flatten)]
    pub lane: crate::calls::Lane,
    pub register_value: Expr,
    pub value: Expr,
    pub definition_instructions: BTreeSet<u64>,
    pub trace_complete: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Exit {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<MemberValue>,
    pub instruction: u64,
    pub ir: String,
    /// The full architectural value before applying a declaration or path fact.
    pub register_value: Expr,
    pub value: Expr,
    pub origin: Origin,
    pub observed_bits: Option<u16>,
    pub definition_instructions: BTreeSet<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub condition: Option<ZeroCondition>,
    pub trace_complete: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ZeroCondition {
    pub instruction: u64,
    pub ir: String,
    pub bits: u16,
    pub equals: u64,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialOrd, Ord, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UseKind {
    Operand,
    CallArgument,
    DeclaredReturn,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialOrd, Ord, PartialEq, Eq)]
pub struct CallerUse {
    /// SIMD backing register. Existing integer observations refer to x0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub register: Option<String>,
    pub kind: UseKind,
    pub caller: u64,
    pub call_instruction: u64,
    pub use_instruction: u64,
    pub observed_bits: u16,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Evidence {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backing_register: Option<String>,
    pub register: String,
    pub declared_type: Option<Scalar>,
    pub declaration_provenance: Option<String>,
    pub exits: Vec<Exit>,
    pub caller_uses: Vec<CallerUse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_diagnostic: Option<String>,
}

struct Definitions<'a> {
    nodes: BTreeMap<&'a str, &'a Node>,
    offsets: BTreeMap<String, Offset>,
}
struct Trace {
    instructions: BTreeSet<u64>,
    remaining: usize,
    complete: bool,
}
impl Definitions<'_> {
    // A bounded expression keeps loops and shared subexpressions from exploding.
    // At the boundary keep the original SSA reference, including its width.
    fn resolve(&self, e: &Expr, trace: &mut Trace, depth: usize) -> Expr {
        if depth == 0 || trace.remaining == 0 {
            trace.complete = false;
            return e.clone();
        }
        trace.remaining -= 1;
        match &e.term {
            Term::Value(v) => {
                let Some(n) = self.nodes.get(v.as_str()) else {
                    return e.clone();
                };
                if n.kind != "phi" {
                    trace.instructions.extend(&n.sources);
                }
                if n.dest.as_ref() != Some(v) {
                    return e.clone();
                }
                self.resolve(&n.expr, trace, depth - 1)
            }
            Term::Apply(op, args) if op == "load" => {
                if let Some((stored, store)) = frame::stored_value(e, &self.nodes, &self.offsets) {
                    trace.instructions.extend(&store.sources);
                    return self.resolve(stored, trace, depth - 1);
                }
                // A memory version is an input to the load. Its complete store
                // history is not a sequence of definitions of the loaded bits.
                let mut value = e.clone();
                if let Term::Apply(_, a) = &mut value.term {
                    a[1] = self.resolve(&args[1], trace, depth - 1);
                }
                value
            }
            Term::Apply(op, args) => {
                let values: Vec<_> = args
                    .iter()
                    .map(|arg| self.resolve(arg, trace, depth - 1))
                    .collect();
                if op == "trunc"
                    && values[0].bits == 128
                    && let Some(low) = crate::ir::fp_abi::low_input(&values[0], e.bits)
                {
                    if low.bits == e.bits {
                        return low.clone();
                    }
                    return Expr {
                        bits: e.bits,
                        term: Term::Apply("trunc".into(), vec![low.clone()]),
                    };
                }
                if op == "phi"
                    && let Some(first) = values.first()
                    && values.iter().all(|v| v == first)
                {
                    return first.clone();
                }
                Expr {
                    bits: e.bits,
                    term: Term::Apply(op.clone(), values),
                }
            }
            _ => e.clone(),
        }
    }

    fn origin(&self, value: &Expr) -> Origin {
        match &value.term {
            Term::Value(v) if v == "x0_in" => Origin::UnchangedInput,
            Term::Value(v) => match self.nodes.get(v.as_str()) {
                Some(n)
                    if n.kind == "call"
                        && v == &format!("x0_{}", n.id)
                        && n.call
                            .as_ref()
                            .is_none_or(|c| c.result_ssa.as_ref() == Some(v)) =>
                {
                    Origin::ForwardedCallResult
                }
                None if v.ends_with("_in") => Origin::Computed,
                _ => Origin::Unknown,
            },
            Term::Apply(op, _) if op == "indirect_result" => Origin::IndirectStorage,
            Term::Apply(op, _) if op == "phi" => Origin::Unknown,
            Term::Apply(_, _) | Term::Constant(_) => Origin::Computed,
            _ => Origin::Unknown,
        }
    }
}

pub(crate) fn collect(
    blocks: &[IrBlock],
    entry: u64,
    frame: &Frame,
    interfaces: &Interfaces,
    fp_bits: Option<u16>,
) -> Evidence {
    let mut nodes = BTreeMap::new();
    for n in blocks.iter().flat_map(|b| &b.nodes) {
        for d in n.dest.iter().chain(&n.outputs) {
            nodes.insert(d.as_str(), n);
        }
    }
    let defs = Definitions {
        nodes,
        offsets: if frame.slots.is_empty() {
            BTreeMap::new()
        } else {
            frame::offsets(blocks, "sp_in")
        },
    };
    let lanes = interfaces.declaration.as_ref().map_or_else(
        || crate::ir::fp_abi::observed_lanes(&interfaces.fp_caller_uses),
        |d| d.result_lanes.clone(),
    );
    let facts = crate::ir::zero_edges(blocks, entry);
    let mut exits = Vec::new();
    for block in blocks {
        for n in block.nodes.iter().filter(|n| n.kind == "return") {
            let register = match &n.expr.term {
                Term::Apply(op, a) if op == "abi_return_candidates" => &a[0],
                _ => &n.expr,
            };
            let mut trace = Trace {
                instructions: BTreeSet::new(),
                remaining: 256,
                complete: true,
            };
            let mut value = if matches!(&register.term,Term::Apply(op,_) if op=="indirect_result") {
                register.clone()
            } else {
                defs.resolve(register, &mut trace, 32)
            };
            let condition = facts.get(&block.address).and_then(|(v, id, sites)| {
                let same = v == register
                    || matches!(&v.term, Term::Apply(op, a)
                    if op == "trunc" && a.as_slice() == std::slice::from_ref(register));
                same.then(|| ZeroCondition {
                    instruction: sites[0],
                    ir: id.clone(),
                    bits: v.bits,
                    equals: 0,
                })
            });
            let origin = if condition.as_ref().is_some_and(|c| c.bits == register.bits) {
                value = Expr {
                    bits: register.bits,
                    term: Term::Constant(0),
                };
                Origin::BranchCondition
            } else {
                if fp_bits.is_some() {
                    let low = match &value.term {
                        Term::Apply(op, a) if op == "trunc" => &a[0],
                        _ => &value,
                    };
                    match &low.term {
                        Term::Value(v) if v == "v0_in" => Origin::UnchangedInput,
                        Term::Value(v)
                            if defs.nodes.get(v.as_str()).is_some_and(|n| n.kind == "call") =>
                        {
                            Origin::ForwardedCallResult
                        }
                        _ => defs.origin(&value),
                    }
                } else {
                    defs.origin(&value)
                }
            };
            let observed_bits = match &value.term {
                _ if value.bits == 0 => None,
                Term::Apply(op, a) if op == "zext" => Some(a[0].bits),
                _ if origin == Origin::Unknown => None,
                _ => Some(value.bits),
            };
            let mut members = vec![];
            if let Term::Apply(op, args) = &register.term
                && matches!(op.as_str(), "hfa_return" | "observed_fp_lanes")
            {
                for (lane, expr) in lanes.iter().zip(args) {
                    let mut trace = Trace {
                        instructions: BTreeSet::new(),
                        remaining: 256,
                        complete: true,
                    };
                    let value = defs.resolve(expr, &mut trace, 32);
                    members.push(MemberValue {
                        lane: lane.clone(),
                        register_value: match &expr.term {
                            Term::Apply(op, a) if op == "trunc" => a[0].clone(),
                            _ => expr.clone(),
                        },
                        value,
                        definition_instructions: trace.instructions,
                        trace_complete: trace.complete,
                    });
                }
            }
            exits.push(Exit {
                members,
                instruction: n.sources[0],
                ir: n.id.clone(),
                register_value: match &register.term {
                    Term::Apply(op, a) if op == "indirect_result" => a[0].clone(),
                    Term::Apply(op, a) if fp_bits.is_some() && op == "trunc" => a[0].clone(),
                    _ => register.clone(),
                },
                value,
                origin,
                observed_bits,
                definition_instructions: trace.instructions,
                condition,
                trace_complete: trace.complete,
            });
        }
    }
    let decl = interfaces.declaration.as_ref();
    Evidence {
        backing_register: fp_bits.map(|_| "v0".into()),
        register: if decl.is_some_and(|d| d.result_storage.is_some()) {
            "x8 (entry address)".into()
        } else if decl.is_some_and(|d| d.unmapped_return) {
            "unmapped".into()
        } else if lanes.is_empty() {
            fp_bits.map_or_else(|| "x0".into(), |w| crate::calls::view("v0", w))
        } else {
            lanes
                .iter()
                .map(|l| l.abi_register.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        },
        declared_type: decl.and_then(|d| d.return_type.clone()),
        declaration_provenance: decl.map(|d| d.provenance.clone()),
        exits,
        caller_uses: if decl.is_some_and(|d| d.result_storage.is_some()) {
            vec![]
        } else if fp_bits.is_some() || !lanes.is_empty() {
            interfaces.fp_caller_uses.clone()
        } else {
            interfaces.caller_uses.clone()
        },
        caller_diagnostic: interfaces.caller_diagnostic.clone(),
    }
}

/// Find explicit consumers of a specific post-call SSA value. Opaque state
/// snapshots and implicit ABI clobbers are not reads. Only a recorded scalar
/// return declaration establishes a caller use at an otherwise implicit RET.
/// Follow phi operands across CFG joins; actual instructions supply the widths.
pub(crate) fn caller_uses(
    caller: u64,
    blocks: &[IrBlock],
    calls: &BTreeSet<u64>,
) -> BTreeSet<CallerUse> {
    let mut users: BTreeMap<&str, Vec<(&Node, u16)>> = BTreeMap::new();
    fn visit<'a>(
        e: &'a Expr,
        bits: u16,
        n: &'a Node,
        users: &mut BTreeMap<&'a str, Vec<(&'a Node, u16)>>,
    ) {
        match &e.term {
            Term::Value(v) => users.entry(v).or_default().push((n, bits.min(e.bits))),
            Term::Apply(op, a) => {
                for v in a {
                    let width = if op == "trunc" { e.bits } else { v.bits };
                    visit(v, width, n, users);
                }
            }
            _ => {}
        }
    }
    let mut seeds = Vec::new();
    for n in blocks.iter().flat_map(|b| &b.nodes) {
        if n.kind == "call" && calls.contains(&n.sources[0]) {
            seeds.push((n.sources[0], format!("x0_{}", n.id)));
        }
        if matches!(n.kind.as_str(), "opaque" | "opaque_if" | "call_if")
            || (n.kind == "return" && n.text.as_deref() != Some("DWARF return type"))
            || (n.kind == "call" && n.call.is_none())
        {
            continue;
        }
        visit(&n.expr, n.expr.bits, n, &mut users);
    }
    let mut uses = BTreeSet::new();
    for (pc, value) in &seeds {
        let mut queue = vec![value.as_str()];
        let mut seen = BTreeSet::new();
        while let Some(v) = queue.pop() {
            if !seen.insert(v) {
                continue;
            }
            for &(n, bits) in users.get(v).into_iter().flatten() {
                if n.kind == "phi" {
                    if let Some(d) = n.dest.as_deref() {
                        queue.push(d);
                    }
                } else {
                    uses.insert(CallerUse {
                        register: None,
                        kind: match n.kind.as_str() {
                            "call" => UseKind::CallArgument,
                            "return" => UseKind::DeclaredReturn,
                            _ => UseKind::Operand,
                        },
                        caller,
                        call_instruction: *pc,
                        use_instruction: n.sources[0],
                        observed_bits: bits,
                    });
                }
            }
        }
    }
    uses
}
