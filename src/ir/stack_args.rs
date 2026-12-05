//! Darwin stack arguments. Offsets are relative to SP at the BL,
//! which is the callee's entry SP even when either function allocates a frame.
mod unnamed;
use super::{
    Expr, IrBlock, Node, Term, fp_abi,
    result_storage::{Analysis, BytePiece, Reaching},
};
use crate::{calls::Prototype, graph::Properties};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
pub use unnamed::{Unconsumed, ValueFlow};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Parameter {
    pub position: usize,
    pub offset: u64,
    pub bits: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_position: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub member_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub floating_point: bool,
    /// Set only for a declared ellipsis and an observed scalar read within one ABI slot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unnamed_slot_bytes: Option<u64>,
    pub reads: Vec<Read>,
}
impl Parameter {
    pub(crate) fn declared(
        position: usize,
        source: usize,
        offset: u64,
        bits: u16,
        floating_point: bool,
        name: Option<String>,
        member: Option<(Option<String>, u64)>,
    ) -> Self {
        let (field, member_offset) = member.map_or((None, None), |(f, o)| (f, Some(o)));
        Self {
            position,
            offset,
            bits,
            floating_point,
            name,
            member_offset,
            field,
            source_position: Some(source),
            unnamed_slot_bytes: None,
            reads: Vec::new(),
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ControlEdge {
    pub from: u64,
    pub to: u64,
    pub kind: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Read {
    #[serde(default)]
    pub block: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guards: Vec<ControlEdge>,
    pub ir: String,
    pub instruction: u64,
    pub offset: u64,
    pub bits: u16,
    pub uses: Vec<OperandUse>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OperandUse {
    pub ir: String,
    pub instruction: u64,
    pub operation: String,
    pub stack_offset: u64,
    pub bits: u16,
    /// Zero-based arithmetic operand, excluding the FP environment.
    pub operand: usize,
    pub path: Vec<Site>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Site {
    pub ir: String,
    pub instruction: u64,
}
impl From<&Node> for Site {
    fn from(n: &Node) -> Self {
        Self {
            ir: n.id.clone(),
            instruction: n.sources[0],
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Transfer {
    /// Only a matched, fixed-arity declaration establishes a source argument count.
    #[serde(default)]
    pub source_arity: Option<usize>,
    pub caller: u64,
    pub callee: u64,
    pub instruction: u64,
    pub ir: String,
    pub call_sp: Expr,
    pub members: Vec<Member>,
    /// Additional stack writes at this invocation. Source arity is unknown.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unconsumed_candidates: Vec<Unconsumed>,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Supply {
    ObservedStore,
    OverlapsCallerRead,
    PartialOrPathDependent,
    Unconfirmed,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Member {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supply: Option<Supply>,
    #[serde(flatten)]
    pub parameter: Parameter,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_flow: Option<ValueFlow>,
    pub reaching: Reaching,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub byte_pieces: Vec<BytePiece>,
}

/// Apple packs named arguments at natural alignment, including narrow scalars.
pub(crate) fn allocate(cursor: &mut Option<u64>, size: u64, align: u64) -> Option<u64> {
    let next = cursor.take()?;
    if size == 0 || !align.is_power_of_two() || align > 16 {
        return None;
    }
    let start = next.checked_add(align - 1)? & !(align - 1);
    *cursor = Some(start.checked_add(size)?);
    Some(start)
}

// Follow only width-preserving low-lane copies and exact reaching spills.
// Stop at arithmetic so a later addition is not reported as an operand of the subtraction.
fn source<'a>(
    analysis: &Analysis<'a>,
    mut e: &'a Expr,
    bits: u16,
    path: &mut Vec<Site>,
) -> Option<(&'a str, u16)> {
    let mut skip = 0u16;
    let mut node = None;
    let mut budget = 96;
    for _ in 0..64 {
        let end = skip.checked_mul(8)?.checked_add(bits)?;
        if end > e.bits {
            return None;
        }
        if let Some(low) = fp_abi::low_input(e, end) {
            e = low;
            continue;
        }
        match &e.term {
            Term::Value(v) => {
                let (n, _) = analysis.defs.get(v.as_str())?;
                if n.kind != "assign" || n.dest.as_ref() != Some(v) {
                    return None;
                }
                path.push(Site::from(*n));
                node = Some(n.id.as_str());
                e = &n.expr;
            }
            Term::Apply(op, a) if op == "load" => {
                if let Some((stored, store, delta)) =
                    analysis.spill_slice(a, skip, bits, &mut budget)
                {
                    skip = delta;
                    path.push(Site::from(store));
                    e = stored;
                } else {
                    return Some((node?, skip));
                }
            }
            _ => return None,
        }
    }
    None
}
fn transfer(
    caller: u64,
    analysis: &Analysis<'_>,
    n: &Node,
    declaration: Option<&Prototype>,
    locals: &[(i64, u64)],
) -> Option<Transfer> {
    let call = n.call.as_ref()?;
    let callee = call.prototype.target?;
    let Term::Apply(_, operands) = &n.expr.term else {
        return None;
    };
    let mut members = Vec::new();
    let mut call_sp = call.stack_pointer.clone();
    for slot in &call.prototype.stack_parameters {
        let load = operands.get(1 + slot.position)?;
        let Term::Apply(_, args) = &load.term else {
            return None;
        };
        let Term::Apply(_, address) = &args.get(1)?.term else {
            return None;
        };
        call_sp.get_or_insert_with(|| address[0].clone());
        let (reaching, byte_pieces) = analysis.load_evidence(load, slot.offset);
        let supply = (slot.source_position.is_none()).then(|| {
            let local = analysis.address(&args[1], &mut 96).is_some_and(|a| {
                a.base == "sp_in"
                    && locals.iter().any(|&(start, size)| {
                        i128::from(start) < i128::from(a.off) + i128::from(slot.bits.div_ceil(8))
                            && i128::from(a.off) < i128::from(start) + i128::from(size)
                    })
            });
            if local {
                Supply::OverlapsCallerRead
            } else if !reaching.unknown
                && !reaching.may_be_unwritten
                && !reaching.definitions.is_empty()
            {
                Supply::ObservedStore
            } else if !reaching.definitions.is_empty() || !byte_pieces.is_empty() {
                Supply::PartialOrPathDependent
            } else {
                Supply::Unconfirmed
            }
        });
        members.push(Member {
            supply,
            parameter: slot.clone(),
            value_flow: if slot.source_position.is_none() {
                unnamed::value_flow(analysis, &reaching, declaration, slot)
            } else {
                None
            },
            reaching,
            byte_pieces,
        });
    }
    let call_sp = call_sp?;
    let unconsumed_candidates = unnamed::unconsumed(analysis, call, &call_sp, operands, locals);
    Some(Transfer {
        source_arity: declaration_arity(&call.prototype),
        unconsumed_candidates,
        caller,
        callee,
        instruction: n.sources[0],
        ir: n.id.clone(),
        call_sp,
        members,
    })
}

fn declaration_arity(proto: &Prototype) -> Option<usize> {
    (!proto.variadic && !proto.formals.is_empty()).then_some(proto.formals.len())
}

pub(super) fn analyze(
    entry: u64,
    blocks: &[IrBlock],
    decl: Option<&Prototype>,
    graph: &Properties,
) -> (Vec<Parameter>, Vec<Transfer>) {
    let mut parameters = decl.map(|d| d.stack_parameters.clone()).unwrap_or_default();
    let nodes = || blocks.iter().flat_map(|b| &b.nodes);
    let incoming = !parameters.is_empty()
        || (decl.is_none_or(|d| d.variadic) && nodes().any(|n| n.kind == "assign"));
    if !incoming
        && !nodes().any(|n| {
            n.call
                .as_ref()
                .is_some_and(|c| c.prototype.variadic || !c.prototype.stack_parameters.is_empty())
        })
    {
        return (parameters, vec![]);
    }
    let mut analysis = Analysis::new(entry, blocks);
    analysis.result_pointer_known = decl.is_some_and(|d| d.result_storage.is_some());
    let locals = if nodes().any(|n| {
        n.call
            .as_ref()
            .is_some_and(|c| unnamed::candidate_start(&c.prototype).is_some())
    }) {
        unnamed::caller_reads(&analysis, blocks)
    } else {
        Vec::new()
    };
    let calls = nodes()
        .filter_map(|n| transfer(entry, &analysis, n, decl, &locals))
        .collect();
    if !incoming {
        return (parameters, calls);
    }
    let mut reads = BTreeMap::new();
    let mut predecessors: BTreeMap<u64, Vec<(u64, &crate::analysis::Edge)>> = BTreeMap::new();
    for b in blocks {
        for e in &b.edges {
            if e.local
                && let Some(to) = e.target
            {
                predecessors.entry(to).or_default().push((b.address, e));
            }
        }
    }
    let branches: std::collections::BTreeSet<_> = blocks
        .iter()
        .filter(|b| b.edges.len() == 2)
        .map(|b| b.address)
        .collect();
    let mut next_position = decl
        .and_then(|d| d.formals.last())
        .map_or(0, |f| f.first_operand + f.operand_count.max(1));
    // Only incoming bytes that survive to the load can be named after a parameter.
    for (block, n) in blocks
        .iter()
        .flat_map(|b| b.nodes.iter().map(move |n| (b.address, n)))
        .filter(|(_, n)| n.kind == "assign")
    {
        n.expr.walk(&mut |e| {
            if reads.len() >= 512 {
                return;
            }
            let Term::Apply(op, args) = &e.term else {
                return;
            };
            if op != "load" {
                return;
            }
            let Some(address) = analysis.address(&args[1], &mut 256) else {
                return;
            };
            if address.base != "sp_in" {
                return;
            }
            let Ok(offset) = u64::try_from(address.off) else {
                return;
            };
            let Term::Value(token) = &args[0].term else {
                return;
            };
            let (r, _) =
                analysis.read_access(token, &address, offset, u64::from(e.bits.div_ceil(8)));
            if !r.may_be_unwritten || r.unknown || !r.definitions.is_empty() {
                return;
            }
            let unnamed = decl
                .and_then(|d| d.unnamed_stack_start)
                .is_some_and(|start| {
                    offset >= start && offset % 8 == 0 && matches!(e.bits, 32 | 64)
                });
            // Alternative va_arg types on different branches can read the
            // same slot. Keep one machine operand and each individual read.
            if unnamed
                && let Some(slot) = parameters
                    .iter_mut()
                    .find(|s| s.unnamed_slot_bytes.is_some() && s.offset == offset)
            {
                slot.bits = slot.bits.max(e.bits);
            }
            let unknown_prefix =
                decl.is_some_and(|d| d.variadic && d.unnamed_stack_start.is_none());
            if (decl.is_none() || unnamed || unknown_prefix)
                && parameters.len() < 128
                && !parameters.iter().any(|s| {
                    s.offset == offset
                        && (s.bits == e.bits || unnamed && s.unnamed_slot_bytes.is_some())
                })
            {
                parameters.push(Parameter {
                    position: next_position,
                    offset,
                    bits: e.bits,
                    unnamed_slot_bytes: unnamed.then_some(8),
                    ..Default::default()
                });
                next_position += 1;
            }
            for (idx, s) in parameters.iter_mut().enumerate() {
                let captures = if decl.is_some() {
                    offset < s.offset + u64::from(s.bits.div_ceil(8))
                        && s.offset < offset + u64::from(e.bits.div_ceil(8))
                } else {
                    s.offset == offset && s.bits == e.bits
                };
                if captures {
                    let loc = s.reads.len();
                    let mut guards = Vec::new();
                    let mut at = block;
                    for _ in 0..64 {
                        let Some(&Some(parent)) = graph.dominators.get(&at) else {
                            break;
                        };
                        if let Some([(from, edge)]) = predecessors.get(&at).map(Vec::as_slice)
                            && *from == parent
                            && branches.contains(from)
                        {
                            guards.push(ControlEdge {
                                from: parent,
                                to: at,
                                kind: edge.kind.clone(),
                            });
                        }
                        if parent == at {
                            break;
                        }
                        at = parent;
                    }
                    s.reads.push(Read {
                        block,
                        guards,
                        ir: n.id.clone(),
                        instruction: n.sources[0],
                        offset,
                        bits: e.bits,
                        uses: Vec::new(),
                    });
                    reads
                        .entry(n.id.as_str())
                        .or_insert_with(Vec::new)
                        .push((idx, loc));
                }
            }
        });
    }
    for n in
        nodes().filter(|n| !reads.is_empty() && matches!(n.kind.as_str(), "fp_eval" | "assign"))
    {
        let mut e = &n.expr;
        if let Term::Apply(op, args) = &e.term
            && op == "zext"
        {
            e = &args[0];
        }
        let Term::Apply(op, args) = &e.term else {
            continue;
        };
        let inputs = if n.kind == "fp_eval" {
            &args[2..]
        } else if matches!(op.as_str(), "add" | "sub" | "mul") {
            args.as_slice()
        } else {
            continue;
        };
        for (operand, e) in inputs.iter().enumerate() {
            let mut path = Vec::new();
            if let Some((id, delta)) = source(&analysis, e, e.bits, &mut path)
                && let Some(found) = reads.get(id)
            {
                for &(slot, read) in found {
                    let p = &mut parameters[slot];
                    let r = &mut p.reads[read];
                    let stack_offset = r.offset + u64::from(delta);
                    if p.offset <= stack_offset
                        && stack_offset + u64::from(e.bits / 8) <= p.offset + u64::from(p.bits / 8)
                    {
                        r.uses.push(OperandUse {
                            ir: n.id.clone(),
                            instruction: n.sources[0],
                            operation: op.clone(),
                            operand,
                            stack_offset,
                            bits: e.bits,
                            path: path.clone(),
                        });
                    }
                }
            }
        }
    }
    for slot in parameters
        .iter_mut()
        .filter(|s| s.source_position.is_none())
    {
        slot.floating_point = !slot.reads.is_empty()
            && slot.reads.iter().all(|r| {
                r.bits == slot.bits
                    && !r.uses.is_empty()
                    && r.uses.iter().all(|u| {
                        u.bits == slot.bits
                            && u.operation.starts_with("aarch64_")
                            && !u.operation.starts_with("aarch64_scvtf")
                    })
            });
    }
    parameters.sort_by_key(|s| s.offset);
    if let Some(d) = decl
        && d.variadic
    {
        let first = d
            .formals
            .last()
            .map_or(0, |f| f.first_operand + f.operand_count.max(1));
        for (i, s) in parameters
            .iter_mut()
            .filter(|s| s.source_position.is_none())
            .enumerate()
        {
            s.position = first + i;
        }
    }
    (parameters, calls)
}
