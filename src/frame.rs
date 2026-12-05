//! Affine stack offsets over register SSA. Conflicting offsets join to Unknown.
use crate::ir::{Expr, IrBlock, Term};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Offset {
    Pending,
    Known(i64),
    Unknown,
}
impl Offset {
    fn join(self, next: Self) -> Self {
        match (self, next) {
            (Self::Pending, x) | (x, Self::Pending) => x,
            (a, b) if a == b => a,
            _ => Self::Unknown,
        }
    }
}
pub(crate) fn affine(e: &Expr, values: &BTreeMap<String, Offset>, stack: &str) -> Offset {
    match &e.term {
        Term::Value(v) if v == stack => Offset::Known(0),
        Term::Value(v) => values.get(v).copied().unwrap_or(Offset::Unknown),
        Term::Apply(op, args) if op == "phi" => args
            .iter()
            .fold(Offset::Pending, |s, v| s.join(affine(v, values, stack))),
        Term::Apply(op, a) if (op == "add" || op == "sub") && a.len() == 2 => {
            if let Term::Constant(n) = a[1].term {
                let off = if e.bits == 32 {
                    n as i32 as i64
                } else {
                    n as i64
                };
                match affine(&a[0], values, stack) {
                    Offset::Known(x) => if op == "add" {
                        x.checked_add(off)
                    } else {
                        x.checked_sub(off)
                    }
                    .map_or(Offset::Unknown, Offset::Known),
                    v => v,
                }
            } else {
                Offset::Unknown
            }
        }
        _ => Offset::Unknown,
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Slot {
    pub offset: i64,
    pub bits: u16,
    pub reads: BTreeSet<u64>,
    pub writes: BTreeSet<u64>,
}
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Frame {
    pub observed_stack_depth: u64,
    pub slots: Vec<Slot>,
}
pub fn recover(blocks: &[IrBlock], arch: &str) -> Frame {
    let sp = match arch {
        "x86" => "esp",
        "x86-64" => "rsp",
        _ => "sp",
    };
    let input = format!("{sp}_in");
    let values = offsets(blocks, &input);
    let mut slots = BTreeMap::new();
    let mut depth = 0;
    for n in blocks.iter().flat_map(|b| &b.nodes) {
        if let Some(d) = &n.dest
            && d.strip_prefix(sp).is_some_and(|s| s.starts_with('_'))
            && let Some(Offset::Known(x)) = values.get(d)
            && *x < 0
        {
            depth = depth.max(x.unsigned_abs())
        }
        n.expr.walk(&mut |e| {
            if let Term::Apply(op, a) = &e.term
                && matches!(op.as_str(), "load" | "store")
                && a.len() >= 2
                && let Offset::Known(off) = affine(&a[1], &values, &input)
            {
                let w = if op == "load" { e.bits } else { a[2].bits };
                let slot = slots.entry((off, w)).or_insert_with(|| Slot {
                    offset: off,
                    bits: w,
                    reads: BTreeSet::new(),
                    writes: BTreeSet::new(),
                });
                if op == "load" {
                    slot.reads.extend(&n.sources)
                } else {
                    slot.writes.extend(&n.sources)
                }
            }
        });
    }
    Frame {
        observed_stack_depth: depth,
        slots: slots.into_values().collect(),
    }
}

pub(crate) fn offsets(blocks: &[IrBlock], input: &str) -> BTreeMap<String, Offset> {
    let mut values = BTreeMap::new();
    let mut deps = BTreeMap::<String, Vec<usize>>::new();
    let mut nodes = vec![];
    for n in blocks.iter().flat_map(|b| &b.nodes) {
        if let Some(d) = &n.dest {
            if n.expr.bits == 0 {
                continue;
            }
            values.insert(d.clone(), Offset::Pending);
            n.expr.walk(&mut |e| {
                if let Term::Value(v) = &e.term {
                    deps.entry(v.clone()).or_default().push(nodes.len())
                }
            });
            nodes.push(n);
        }
    }
    let mut queue = (0..nodes.len()).collect::<VecDeque<_>>();
    while let Some(i) = queue.pop_front() {
        let n = nodes[i];
        let d = n.dest.as_ref().unwrap();
        let v = values[d].join(affine(&n.expr, &values, input));
        if values[d] != v {
            values.insert(d.clone(), v);
            if let Some(uses) = deps.get(d) {
                queue.extend(uses)
            }
        }
    }
    values
}

pub(crate) fn private_leaf(p: &crate::ir::Program) -> bool {
    let [block] = p.blocks.as_slice() else {
        return false;
    };
    if !block.nodes.last().is_some_and(|n| n.kind == "return")
        || !block.edges.is_empty()
        || block.nodes.iter().any(|n| {
            !matches!(
                n.kind.as_str(),
                "assign" | "store" | "nop" | "guard" | "return"
            )
        })
    {
        return false;
    }
    let offsets = offsets(&p.blocks, "sp_in");
    block.nodes.iter().all(|n| {
        let mut safe = true;
        n.expr.walk(&mut |e| {
            if let Term::Apply(op, a) = &e.term
                && matches!(op.as_str(), "load" | "store" | "load_aligned" | "store_aligned") {
                let bits = if op.starts_with("load") { e.bits } else { a[2].bits };
                safe &= matches!(affine(&a[1], &offsets, "sp_in"), Offset::Known(off) if i128::from(off) + i128::from(bits.div_ceil(8)) <= 0);
            }
        });
        safe
    })
}

/// Recover an exact private spill through its memory SSA token. Unknown or
/// overlapping writes, calls and joins end the proof.
pub(crate) fn stored_value<'a>(
    load: &Expr,
    defs: &BTreeMap<&str, &'a crate::ir::Node>,
    offsets: &BTreeMap<String, Offset>,
) -> Option<(&'a Expr, &'a crate::ir::Node)> {
    let Term::Apply(op, a) = &load.term else {
        return None;
    };
    if op != "load" || offsets.is_empty() {
        return None;
    }
    let Offset::Known(off) = affine(&a[1], offsets, "sp_in") else {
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
        let Offset::Known(dst) = affine(&a[1], offsets, "sp_in") else {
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
