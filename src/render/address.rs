//! Resolve byte addresses from SSA values. A C pointer's element stride only
//! enters the display after an exact, unique DWARF member match.
use super::{Writer, ty};
use crate::{
    calls::{Member, PointerLayout, Qualifiers},
    frame::{self, Offset},
    ir::{Expr, Node, Program, Term},
};
use std::collections::{BTreeMap, BTreeSet};

type Definitions<'a> = BTreeMap<&'a str, &'a Node>;

struct Root<'a> {
    ssa: String,
    layout: Option<&'a PointerLayout>,
}
struct Address<'a> {
    root: &'a Root<'a>,
    // None means that the offset is computed at runtime.
    bytes: Option<i64>,
}
pub(super) struct Addresses<'a> {
    pub enabled: bool,
    pub bases: BTreeSet<String>,
    roots: BTreeMap<String, Root<'a>>,
    offsets: BTreeMap<String, Offset>,
}
impl<'a> Addresses<'a> {
    pub fn new(program: &'a Program) -> Self {
        let mut bases = BTreeSet::new();
        let mut roots = BTreeMap::new();
        let mut offsets = BTreeMap::new();
        if let Some(layouts) = &program.pointer_layouts {
            let mut insert = |ssa: String, id: Option<usize>| {
                roots.insert(
                    ssa.clone(),
                    Root {
                        ssa,
                        layout: id.and_then(|id| layouts.get(&id)),
                    },
                );
            };
            if let Some(decl) = &program.declaration {
                for arg in decl.parameters.iter().filter(|a| a.pointer) {
                    insert(format!("{}_in", arg.register), arg.pointer_die);
                }
            } else {
                for arg in program
                    .signature
                    .parameters
                    .iter()
                    .filter(|a| a.address_operand)
                {
                    insert(format!("{}_in", arg.register), None);
                }
            }
            for n in program.blocks.iter().flat_map(|b| &b.nodes) {
                if let Some(call) = &n.call
                    && let Some(t) = &call.prototype.return_type
                    && t.pointer
                    && let Some(ssa) = &call.result_ssa
                {
                    insert(ssa.clone(), t.pointer_die);
                }
                n.expr.walk(&mut |e| {
                    if let Term::Apply(op, a) = &e.term
                        && matches!(op.as_str(), "load" | "store")
                        && let Term::Value(v) = &a[1].term
                    {
                        bases.insert(v.clone());
                    }
                });
            }
            if !program.frame.slots.is_empty() {
                offsets = frame::offsets(&program.blocks, "sp_in");
            }
        }
        Self {
            enabled: program.pointer_layouts.is_some(),
            bases,
            roots,
            offsets,
        }
    }

    pub(super) fn stack_offset(&self, addr: &Expr) -> Option<i64> {
        match frame::affine(addr, &self.offsets, "sp_in") {
            Offset::Known(off) => Some(off),
            _ => None,
        }
    }

    // Walk backwards through the load's actual memory SSA token. An unknown
    // address, call, join or partially overlapping store ends the proof.
    fn stored<'n>(&self, load: &Expr, defs: &Definitions<'n>) -> Option<(&'n Expr, &'n Node)> {
        let Term::Apply(op, a) = &load.term else {
            return None;
        };
        if op != "load" || self.offsets.is_empty() {
            return None;
        }
        let Offset::Known(off) = frame::affine(&a[1], &self.offsets, "sp_in") else {
            return None;
        };
        if off >= 0 {
            return None;
        }
        let mut token = &a[0];
        for _ in 0..32 {
            let Term::Value(v) = &token.term else {
                return None;
            };
            let &n = defs.get(v.as_str())?;
            let Term::Apply(op, a) = &n.expr.term else {
                return None;
            };
            if op != "store" {
                return None;
            }
            let Offset::Known(dst) = frame::affine(&a[1], &self.offsets, "sp_in") else {
                return None;
            };
            if off == dst && load.bits == a[2].bits {
                return Some((&a[2], n));
            }
            if i128::from(off) < i128::from(dst) + i128::from(a[2].bits.div_ceil(8))
                && i128::from(dst) < i128::from(off) + i128::from(load.bits.div_ceil(8))
            {
                return None;
            }
            token = &a[0];
        }
        None
    }

    fn resolve<'n>(
        &self,
        e: &Expr,
        defs: &Definitions<'n>,
        trace: &mut Vec<&'n Node>,
        depth: u8,
    ) -> Option<Address<'_>> {
        if depth == 0 || e.bits != 64 || self.roots.is_empty() {
            return None;
        }
        match &e.term {
            Term::Value(v) => {
                if let Some(root) = self.roots.get(v) {
                    return Some(Address {
                        root,
                        bytes: Some(0),
                    });
                }
                let &n = defs.get(v.as_str())?;
                if n.kind != "assign" && n.kind != "phi" {
                    return None;
                }
                trace.push(n);
                self.resolve(&n.expr, defs, trace, depth - 1)
            }
            Term::Apply(op, a) if matches!(op.as_str(), "add" | "sub") && a.len() == 2 => {
                let mut addr = self.resolve(&a[0], defs, trace, depth - 1)?;
                addr.bytes = match (&a[1].term, addr.bytes) {
                    (Term::Constant(v), Some(old)) if op == "add" => old.checked_add(*v as i64),
                    (Term::Constant(v), Some(old)) => old.checked_sub(*v as i64),
                    _ => None,
                };
                Some(addr)
            }
            Term::Apply(op, _) if op == "load" => {
                let (stored, n) = self.stored(e, defs)?;
                trace.push(n);
                self.resolve(stored, defs, trace, depth - 1)
            }
            _ => None,
        }
    }
    pub fn is_pointer(&self, e: &Expr) -> bool {
        matches!(&e.term,Term::Value(v) if self.roots.contains_key(v))
    }
}
// Inspect every overlapping member, including overlap across an element
// boundary. Only one entire, compatible member may become a C lvalue.
fn member_at(
    layout: &PointerLayout,
    bytes: Option<i64>,
    bits: u16,
) -> (Qualifiers, Option<(&Member, u64)>) {
    let mut quals = layout.qualifiers;
    let Some((offset, stride)) = bytes.zip(layout.stride.filter(|s| *s != 0)) else {
        for m in &layout.members {
            quals.is_const |= m.qualifiers.is_const;
            quals.is_volatile |= m.qualifiers.is_volatile;
        }
        return (quals, None);
    };
    let within = i128::from(offset).rem_euclid(i128::from(stride)) as u64;
    let end = u128::from(within) + u128::from(bits.div_ceil(8));
    let mut selected = None;
    let mut overlaps = 0;
    for m in &layout.members {
        let wrap = end.saturating_sub(u128::from(stride));
        if u128::from(m.offset) < wrap
            || (u128::from(m.offset) < end
                && u128::from(within) < u128::from(m.offset) + u128::from(m.size))
        {
            quals.is_const |= m.qualifiers.is_const;
            quals.is_volatile |= m.qualifiers.is_volatile;
            overlaps += 1;
            if offset >= 0 && within == m.offset && u64::from(bits) == m.size.saturating_mul(8) {
                selected = Some((m, offset as u64 / stride));
            }
        }
    }
    (quals, if overlaps == 1 { selected } else { None })
}
fn qualifiers(q: Qualifiers) -> &'static str {
    match (q.is_const, q.is_volatile) {
        (true, true) => "const volatile ",
        (true, false) => "const ",
        (false, true) => "volatile ",
        _ => "",
    }
}
fn displacement(base: String, subtract: bool, n: i64) -> String {
    if n == 0 {
        return base;
    }
    let sign = if subtract ^ (n < 0) { '-' } else { '+' };
    let n = n.unsigned_abs();
    let size = if n < 16 {
        n.to_string()
    } else {
        format!("{n:#x}")
    };
    format!("{base} {sign} {size}")
}
impl<'nodes> Writer<'nodes> {
    pub(super) fn byte_sum<'a>(
        &self,
        op: &str,
        base: &Expr,
        delta: &Expr,
        quals: &str,
        from: &mut Vec<&'a Node>,
    ) -> String
    where
        'nodes: 'a,
    {
        let quals = if quals.is_empty() {
            self.addresses
                .resolve(base, &self.defs, &mut Vec::new(), 32)
                .and_then(|a| a.root.layout)
                .map_or("", |l| qualifiers(l.qualifiers))
        } else {
            quals
        };
        let base = format!("({quals}u8 *)({})", self.expr(base, from));
        if let Term::Constant(v) = delta.term {
            displacement(base, op == "sub", v as i64)
        } else {
            let mut n = self.expr(delta, from);
            if self.addresses.is_pointer(delta) {
                n = format!("(uintptr_t)({n})");
            }
            format!("{base} {} {n}", if op == "sub" { '-' } else { '+' })
        }
    }
    pub(super) fn memory_access<'a>(
        &self,
        addr: &Expr,
        bits: u16,
        stored: Option<&str>,
        from: &mut Vec<&'a Node>,
    ) -> String
    where
        'nodes: 'a,
    {
        let mut trace = vec![];
        let proven = self.addresses.resolve(addr, &self.defs, &mut trace, 32);
        let mut quals = Qualifiers::default();
        let mut known_address = None;
        if let Some(address) = proven {
            from.extend(trace);
            let (q, member) = address
                .root
                .layout
                .map(|l| member_at(l, address.bytes, bits))
                .unwrap_or_default();
            quals = q;
            let base = self
                .effects
                .get(&address.root.ssa)
                .unwrap_or(&address.root.ssa);
            if let Some((m, index)) = member
                && (stored.is_none() || !quals.is_const)
                && let Some(name) = &m.name
            {
                let field = if index == 0 {
                    format!("{base}->{name}")
                } else {
                    format!("{base}[{index}].{name}")
                };
                // A machine load yields a bit-vector, even for signed C members.
                return match (stored, &m.pointer_type) {
                    (Some(value), Some(pointer)) => format!("{field} = ({pointer})({value})"),
                    (Some(value), None) => format!("{field} = {value}"),
                    (None, Some(_)) => format!("(uintptr_t)({field})"),
                    (None, None) if m.signed => format!("({})({field})", ty(bits)),
                    _ => field,
                };
            }
            if let Some(bytes) = address.bytes {
                known_address = Some(displacement(
                    format!("({}u8 *)({base})", qualifiers(quals)),
                    false,
                    bytes,
                ));
            }
        }
        let ptr = known_address.unwrap_or_else(|| {
            if let Term::Apply(op, a) = &addr.term
                && matches!(op.as_str(), "add" | "sub")
                && a.len() == 2
            {
                self.byte_sum(op, &a[0], &a[1], qualifiers(quals), from)
            } else {
                self.expr(addr, from)
            }
        });
        if stored.is_some() {
            quals.is_const = false;
        }
        let field = format!("*({}{}*)({ptr})", qualifiers(quals), ty(bits));
        match stored {
            Some(v) => format!("{field} = {v}"),
            None => field,
        }
    }

    // Prefer the recorded scalar parameter name when a matching-width
    // register read reloads its home through an exact memory SSA definition.
    pub(super) fn scalar_reload<'a>(
        &self,
        v: &str,
        bits: u16,
        from: &mut Vec<&'a Node>,
    ) -> Option<String>
    where
        'nodes: 'a,
    {
        let &n = self.defs.get(v)?;
        let load = match &n.expr.term {
            Term::Apply(op, a) if op == "zext" => &a[0],
            _ => &n.expr,
        };
        if bits != load.bits {
            return None;
        }
        let (stored, store) = self.addresses.stored(load, &self.defs)?;
        let input = match &stored.term {
            Term::Apply(op, a) if op == "trunc" => &a[0].term,
            other => other,
        };
        let Term::Value(name) = input else {
            return None;
        };
        let (width, param) = self.narrow_values.get(name)?;
        if bits != *width || !name.ends_with("_in") {
            return None;
        }
        from.extend([n, store]);
        Some(param.clone())
    }
}
