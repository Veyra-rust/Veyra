//! Fixed-arity Darwin stack arguments. Offsets are relative to SP at the BL,
//! which is the callee's entry SP even when either function allocates a frame.
use super::{
    Expr, IrBlock, Node, Term, fp_abi,
    result_storage::{Analysis, BytePiece, Reaching},
};
use crate::{
    calls::Prototype,
    frame::{self, Frame, Offset},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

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
            reads: Vec::new(),
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Read {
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
    pub caller: u64,
    pub callee: u64,
    pub instruction: u64,
    pub ir: String,
    pub call_sp: Expr,
    pub members: Vec<Member>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Member {
    #[serde(flatten)]
    pub parameter: Parameter,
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
fn transfer(caller: u64, analysis: &Analysis<'_>, n: &Node) -> Option<Transfer> {
    let call = n.call.as_ref()?;
    let Term::Apply(_, operands) = &n.expr.term else {
        return None;
    };
    let mut members = Vec::new();
    let mut call_sp = None;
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
        members.push(Member {
            parameter: slot.clone(),
            reaching,
            byte_pieces,
        });
    }
    Some(Transfer {
        caller,
        callee: call.prototype.target,
        instruction: n.sources[0],
        ir: n.id.clone(),
        call_sp: call_sp?,
        members,
    })
}

pub(super) fn analyze(
    entry: u64,
    blocks: &[IrBlock],
    decl: Option<&Prototype>,
    frame: &Frame,
) -> (Vec<Parameter>, Vec<Transfer>) {
    let mut parameters = decl.map(|d| d.stack_parameters.clone()).unwrap_or_default();
    let nodes = || blocks.iter().flat_map(|b| &b.nodes);
    let incoming =
        !parameters.is_empty() || (decl.is_none() && frame.slots.iter().any(|s| s.offset >= 0));
    if !incoming
        && !nodes().any(|n| {
            n.call
                .as_ref()
                .is_some_and(|c| !c.prototype.stack_parameters.is_empty())
        })
    {
        return (parameters, vec![]);
    }
    let analysis = Analysis::new(entry, blocks);
    let calls = nodes()
        .filter_map(|n| transfer(entry, &analysis, n))
        .collect();
    if !incoming {
        return (parameters, calls);
    }
    let mut reads = BTreeMap::new();
    // Only incoming bytes that survive to the load can be named after a parameter.
    for n in nodes().filter(|n| n.kind == "assign") {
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
            let Offset::Known(off) = frame::affine(&args[1], &analysis.stack, "sp_in") else {
                return;
            };
            let Ok(offset) = u64::try_from(off) else {
                return;
            };
            let (r, _) = analysis.load_evidence(e, offset);
            if !r.may_be_unwritten || r.unknown || !r.definitions.is_empty() {
                return;
            }
            if decl.is_none()
                && parameters.len() < 128
                && !parameters
                    .iter()
                    .any(|s| s.offset == offset && s.bits == e.bits)
            {
                parameters.push(Parameter {
                    position: parameters.len(),
                    offset,
                    bits: e.bits,
                    ..Default::default()
                });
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
                    s.reads.push(Read {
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
    for n in nodes().filter(|n| n.kind == "fp_eval" && !reads.is_empty()) {
        let Term::Apply(op, args) = &n.expr.term else {
            continue;
        };
        for (operand, e) in args.iter().skip(2).enumerate() {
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
    parameters.sort_by_key(|s| s.offset);
    (parameters, calls)
}
