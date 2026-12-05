//! Object arguments on Darwin ARM64. The declaration classifies the source
//! formal. The memory SSA at each call independently describes its backing bytes.
use super::{
    Expr, IrBlock, Node, Term, fp_abi,
    result_storage::{Address, Analysis, Write},
    stack_args::{self, Site},
};
use crate::calls::{Member, Prototype};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Carrier {
    Register(String),
    Stack(u64),
}
impl Carrier {
    pub(crate) fn root(&self) -> String {
        match self {
            Self::Register(r) => format!("{r}_in"),
            Self::Stack(off) => format!("pointer_at_entry_sp_plus_{off}"),
        }
    }
    fn operand(&self, proto: &Prototype) -> Option<usize> {
        let pos = match self {
            Self::Register(r) => {
                proto
                    .parameters
                    .iter()
                    .find(|p| p.register == *r && p.bits == 64)?
                    .position
            }
            Self::Stack(off) => {
                proto
                    .stack_parameters
                    .iter()
                    .find(|p| p.offset == *off && p.bits == 64)?
                    .position
            }
        };
        Some(1 + pos)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Passing {
    ByValue,
    ExplicitPointer,
    ObservedAddress,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Parameter {
    pub carrier: Carrier,
    pub kind: Passing,
    pub source_position: Option<usize>,
    pub name: Option<String>,
    pub type_name: Option<String>,
    pub byte_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<Member>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub accesses_truncated: bool,
    pub accesses: Vec<Access>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Access {
    #[serde(flatten)]
    pub site: Site,
    pub kind: String,
    pub offset: i64,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// Address in the caller namespace when this access is bound to a call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_address: Option<Address>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CopySpan {
    /// Byte offset from the address passed to the callee.
    pub offset: u64,
    pub size: u64,
    pub source: Address,
    pub load: Site,
    pub store: Site,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Observation {
    CopiedBytes,
    PartialCopy,
    PrivateStorage,
    ForwardedAddress,
    DerivedAddress,
    Unresolved,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Binding {
    #[serde(flatten)]
    pub parameter: Parameter,
    pub operand: usize,
    pub address: Expr,
    pub address_sites: Vec<Site>,
    pub object: Option<Address>,
    pub observation: Observation,
    /// Extent checked; without a declaration it is bounded by observed accesses.
    pub inspected_bytes: u64,
    pub copies: Vec<CopySpan>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Invocation {
    pub caller: u64,
    pub callee: u64,
    #[serde(flatten)]
    pub site: Site,
    pub arguments: Vec<Binding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_object: Option<Address>,
}
fn input_carriers(slots: &[stack_args::Parameter]) -> BTreeMap<String, Carrier> {
    (0..8)
        .map(|i| Carrier::Register(format!("x{i}")))
        .chain(
            slots
                .iter()
                .filter(|s| s.bits == 64)
                .map(|s| Carrier::Stack(s.offset)),
        )
        .map(|c| (c.root(), c))
        .collect()
}
fn field_name(p: &Parameter, off: i64, size: u64) -> Option<String> {
    let off = u64::try_from(off).ok()?;
    let mut overlaps = p
        .fields
        .iter()
        .filter(|m| off < m.offset.saturating_add(m.size) && m.offset < off.saturating_add(size));
    let m = overlaps.next()?;
    (m.offset == off && m.size == size && overlaps.next().is_none())
        .then(|| m.name.clone())
        .flatten()
}

/// Exact stores inside a live object supplied by the caller. Such a field
/// is disjoint from a private spill allocated by this invocation.
pub(crate) fn caller_field_stores(params: &[Parameter]) -> BTreeSet<&str> {
    params
        .iter()
        .filter(|p| p.kind == Passing::ExplicitPointer && p.source_position.is_some())
        .flat_map(|p| {
            p.accesses
                .iter()
                .filter(|a| a.kind == "store" && a.field.is_some())
        })
        .map(|a| a.site.ir.as_str())
        .collect()
}

// Recover only bit-preserving paths. Arithmetic on a fetched word is evidence
// of initialization but cannot establish that bytes were copied verbatim.
fn source_byte<'a>(a: &Analysis<'a>, store: &'a Node, mut skip: u16) -> Option<(Site, Address)> {
    let Term::Apply(op, inputs) = &store.expr.term else {
        return None;
    };
    if op != "store" {
        return None;
    }
    let mut n = store;
    let mut e = &inputs[2];
    for _ in 0..64 {
        let end = skip.checked_add(1)?.checked_mul(8)?;
        if end > e.bits {
            return None;
        }
        if let Some(low) = fp_abi::low_input(e, end) {
            e = low;
            continue;
        }
        match &e.term {
            Term::Value(id) => {
                let (def, _) = a.defs.get(id.as_str())?;
                if def.kind != "assign" || def.dest.as_ref() != Some(id) {
                    return None;
                }
                n = def;
                e = &def.expr;
            }
            Term::Apply(op, args) if op == "load" => {
                let mut addr = a.address(&args[1], &mut 96)?;
                addr.off = addr.off.checked_add(i64::from(skip))?;
                return Some((Site::from(n), addr));
            }
            Term::Apply(op, args) if op == "lshr" && args.len() == 2 => {
                let Term::Constant(bits) = args[1].term else {
                    return None;
                };
                if bits % 8 != 0 {
                    return None;
                }
                skip = skip.checked_add((bits / 8).try_into().ok()?)?;
                e = &args[0];
            }
            _ => return None,
        }
    }
    None
}
fn append_source(a: &Analysis<'_>, span: &mut Vec<CopySpan>, w: &Write, offset: u64, size: u64) {
    // A write from a nested call has a different SSA namespace.
    if !w.via_calls.is_empty() {
        return;
    }
    let Some((node, _)) = a.defs.get(format!("memory_{}", w.ir).as_str()) else {
        return;
    };
    let Some(skip) = offset
        .checked_sub(w.offset)
        .and_then(|d| u16::try_from(d).ok())
    else {
        return;
    };
    let Some((load, addr)) = source_byte(a, node, skip) else {
        return;
    };
    // Check both ends of this low-lane projection before claiming the interval.
    let Some(last) = skip
        .checked_add((size - 1) as u16)
        .and_then(|end| source_byte(a, node, end))
    else {
        return;
    };
    if last.0.ir != load.ir
        || addr.base != last.1.base
        || addr.off.checked_add(size as i64 - 1) != Some(last.1.off)
    {
        return;
    }
    if let Some(prev) = span.last_mut()
        && prev.offset + prev.size == offset
        && prev.load.ir == load.ir
        && prev.store.ir == node.id
        && prev.source.base == addr.base
        && prev.source.off.checked_add(prev.size as i64) == Some(addr.off)
    {
        prev.size += size;
        return;
    }
    span.push(CopySpan {
        offset,
        size,
        source: addr,
        load,
        store: Site::from(*node),
    });
}
fn copies(a: &Analysis<'_>, memory: &str, object: &Address, length: u64) -> Vec<CopySpan> {
    let mut spans = Vec::new();
    let mut off = 0;
    while off < length {
        let size = (length - off).min(8);
        let Some(at) = object.off.checked_add(off as i64) else {
            break;
        };
        let address = Address {
            base: object.base.clone(),
            off: at,
        };
        let (r, pieces) = a.read_access(memory, &address, off, size);
        if !r.unknown
            && !r.may_be_unwritten
            && let [w] = r.definitions.as_slice()
        {
            append_source(a, &mut spans, w, off, size);
        } else {
            for p in pieces {
                if !p.reaching.unknown
                    && !p.reaching.may_be_unwritten
                    && let [w] = p.reaching.definitions.as_slice()
                {
                    append_source(a, &mut spans, w, p.offset, p.size);
                }
            }
        }
        off += size;
    }
    spans
}
// Record the machine definitions of the carrier before IR simplification can
// remove register moves. A spill reload includes its store only when memory SSA
// proves where the entire pointer came from.
pub(super) fn address_sites(
    a: &Analysis<'_>,
    expr: &Expr,
    sites: &mut BTreeMap<String, Site>,
    budget: &mut usize,
) {
    if *budget == 0 {
        return;
    }
    *budget -= 1;
    match &expr.term {
        Term::Value(v) => {
            let Some(&(n, _)) = a.defs.get(v.as_str()) else {
                return;
            };
            if n.dest.as_ref() != Some(v) || !matches!(n.kind.as_str(), "assign" | "phi") {
                return;
            }
            if !n.sources.is_empty() && sites.insert(n.id.clone(), Site::from(n)).is_some() {
                return;
            }
            address_sites(a, &n.expr, sites, budget);
        }
        Term::Apply(op, args) if matches!(op.as_str(), "load" | "stack_argument") => {
            address_sites(a, &args[1], sites, budget);
            if let Some((stored, store, 0)) = a.spill_slice(args, 0, expr.bits, budget)
                && stored.bits == expr.bits
            {
                sites.insert(store.id.clone(), Site::from(store));
                address_sites(a, stored, sites, budget);
            }
        }
        Term::Apply(op, args) if matches!(op.as_str(), "add" | "sub" | "phi") => {
            for e in args {
                address_sites(a, e, sites, budget);
            }
        }
        _ => {}
    }
}

fn invocation(
    entry: u64,
    a: &Analysis<'_>,
    n: &Node,
    input: &BTreeMap<String, Carrier>,
) -> Option<Invocation> {
    let call = n.call.as_ref()?;
    let callee = call.prototype.target?;
    let Term::Apply(_, ops) = &n.expr.term else {
        return None;
    };
    let Term::Value(memory) = &ops.first()?.term else {
        return None;
    };
    let mut arguments = Vec::new();
    for p in &call.prototype.object_parameters {
        let Some(operand) = p.carrier.operand(&call.prototype) else {
            continue;
        };
        let Some(expr) = ops.get(operand) else {
            continue;
        };
        let object = a.address(expr, &mut 96);
        let extent = p.byte_size.unwrap_or_else(|| {
            p.accesses
                .iter()
                .filter_map(|r| u64::try_from(r.offset).ok()?.checked_add(r.size))
                .max()
                .unwrap_or(0)
        });
        let mut inspected = 0;
        let mut spans = vec![];
        let observation = match object.as_ref() {
            Some(o) if o.private(1) => {
                inspected = extent.min(256).min(o.off.unsigned_abs());
                spans = copies(a, memory, o, inspected);
                let known: u64 = spans.iter().map(|s| s.size).sum();
                if known > 0 && known == extent {
                    Observation::CopiedBytes
                } else if known > 0 {
                    Observation::PartialCopy
                } else {
                    Observation::PrivateStorage
                }
            }
            Some(o) if input.contains_key(&o.base) && o.off == 0 => Observation::ForwardedAddress,
            Some(o) if input.contains_key(&o.base) => Observation::DerivedAddress,
            _ => Observation::Unresolved,
        };
        let mut parameter = p.clone();
        if let Some(base) = &object {
            for access in &mut parameter.accesses {
                access.caller_address = base.off.checked_add(access.offset).map(|off| Address {
                    base: base.base.clone(),
                    off,
                });
            }
        }
        let mut sites = BTreeMap::new();
        address_sites(a, expr, &mut sites, &mut 96);
        arguments.push(Binding {
            parameter,
            operand,
            address: expr.clone(),
            address_sites: sites.into_values().collect(),
            object,
            observation,
            inspected_bytes: inspected,
            copies: spans,
        });
    }
    (!arguments.is_empty()).then(|| Invocation {
        caller: entry,
        callee,
        site: Site::from(n),
        arguments,
        result_object: call
            .result_location
            .as_ref()
            .and_then(|r| a.address(ops.get(r.operand)?, &mut 96)),
    })
}

pub(super) fn analyze(
    entry: u64,
    blocks: &[IrBlock],
    decl: Option<&Prototype>,
    slots: &[stack_args::Parameter],
) -> (Vec<Parameter>, Vec<Invocation>) {
    let nodes = || blocks.iter().flat_map(|b| &b.nodes);
    let mut parameters = decl
        .map(|d| d.object_parameters.clone())
        .unwrap_or_default();
    if decl.is_some()
        && parameters.is_empty()
        && !nodes().any(|n| {
            n.call
                .as_ref()
                .is_some_and(|c| !c.prototype.object_parameters.is_empty())
        })
    {
        return (parameters, vec![]);
    }
    let mut a = Analysis::new(entry, blocks);
    a.result_pointer_known = decl.is_some_and(|p| p.result_storage.is_some());
    let input = input_carriers(slots);
    // A read supplied by entry memory gives the pointer identity even if the
    // same stack slot is later overwritten or SP has already changed.
    let ids: BTreeMap<_, _> = nodes().map(|n| (n.id.as_str(), n)).collect();
    for s in slots.iter().filter(|s| s.bits == 64) {
        for r in &s.reads {
            if r.offset == s.offset
                && r.bits == 64
                && let Some(n) = ids.get(r.ir.as_str())
                && matches!(&n.expr.term,Term::Apply(op,_) if op=="load")
                && let Some(id) = &n.dest
            {
                a.incoming_pointers
                    .insert(id.clone(), Carrier::Stack(s.offset).root());
            }
        }
    }
    let mut calls = Vec::new();
    for n in nodes() {
        if n.kind == "call" {
            if let Some(c) = invocation(entry, &a, n, &input) {
                calls.push(c);
            }
            continue;
        }
        n.expr.walk(&mut |e| {
            let Term::Apply(op, args) = &e.term else {
                return;
            };
            if !matches!(op.as_str(), "load" | "store") {
                return;
            }
            let Some(addr) = a.address(&args[1], &mut 96) else {
                return;
            };
            let Some(carrier) = input.get(&addr.base) else {
                return;
            };
            let index = parameters.iter().position(|p| &p.carrier == carrier);
            let p = if let Some(i) = index {
                &mut parameters[i]
            } else {
                if decl.is_some() || parameters.len() >= 128 {
                    return;
                }
                parameters.push(Parameter {
                    carrier: carrier.clone(),
                    kind: Passing::ObservedAddress,
                    source_position: None,
                    name: None,
                    type_name: None,
                    byte_size: None,
                    fields: vec![],
                    accesses_truncated: false,
                    accesses: vec![],
                });
                parameters.last_mut().unwrap()
            };
            if p.accesses.len() >= 128 {
                p.accesses_truncated = true;
                return;
            }
            let size = u64::from(if op == "store" { args[2].bits } else { e.bits }.div_ceil(8));
            p.accesses.push(Access {
                site: Site::from(n),
                kind: op.clone(),
                offset: addr.off,
                size,
                field: field_name(p, addr.off, size),
                caller_address: None,
            });
        });
    }
    (parameters, calls)
}
