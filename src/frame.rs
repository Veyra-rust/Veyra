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
/// overlapping writes and calls end the proof. Joins retain each reaching store.
pub(crate) enum StackSource<'a> {
    Store(&'a crate::ir::Node),
    Join(&'a crate::ir::Node, Vec<StackSource<'a>>),
}

impl<'a> StackSource<'a> {
    fn unique_store(&self) -> Option<&'a crate::ir::Node> {
        match self {
            Self::Store(n) => Some(n),
            Self::Join(_, arms) => {
                let first = arms.first()?.unique_store()?;
                arms[1..]
                    .iter()
                    .all(|a| a.unique_store().is_some_and(|n| n.id == first.id))
                    .then_some(first)
            }
        }
    }
}

/// Follow the memory version at a load. Each feasible predecessor must prove a
/// full-width store to this slot. Unknown aliases, calls and overlaps stop a path.
pub(crate) fn stack_source<'a>(
    load: &Expr,
    external_stores: &BTreeSet<&str>,
    offsets: &BTreeMap<String, Offset>,
    def: &impl Fn(&str) -> Option<&'a crate::ir::Node>,
    budget: &mut usize,
) -> Option<StackSource<'a>> {
    let Term::Apply(op, a) = &load.term else {
        return None;
    };
    let Offset::Known(off) = affine(a.get(1)?, offsets, "sp_in") else {
        return None;
    };
    let end = i128::from(off) + i128::from(load.bits.div_ceil(8));
    if op != "load" || end > 0 || load.bits == 0 {
        return None;
    }
    fn reaching<'a>(
        token: &Expr,
        range: (i64, i128, u16),
        external_stores: &BTreeSet<&str>,
        offsets: &BTreeMap<String, Offset>,
        def: &impl Fn(&str) -> Option<&'a crate::ir::Node>,
        budget: &mut usize,
    ) -> Option<StackSource<'a>> {
        *budget = budget.checked_sub(1)?;
        let Term::Value(v) = &token.term else {
            return None;
        };
        let n = def(v)?;
        if n.dest.as_ref() != Some(v) {
            return None;
        }
        let Term::Apply(op, args) = &n.expr.term else {
            return None;
        };
        if op == "phi" && n.kind == "phi" && !args.is_empty() && args.len() == n.incoming.len() {
            let arms = args
                .iter()
                .map(|arg| reaching(arg, range, external_stores, offsets, def, budget))
                .collect::<Option<_>>()?;
            let joined = StackSource::Join(n, arms);
            return Some(match joined.unique_store() {
                Some(store) => StackSource::Store(store),
                None => joined,
            });
        }
        if op != "store" {
            return None;
        }
        let (off, end, bits) = range;
        let Offset::Known(dst) = affine(&args[1], offsets, "sp_in") else {
            if external_stores.contains(n.id.as_str()) {
                return reaching(&args[0], range, external_stores, offsets, def, budget);
            }
            return None;
        };
        if off == dst && args[2].bits == bits {
            return Some(StackSource::Store(n));
        }
        if i128::from(dst) < end
            && i128::from(off) < i128::from(dst) + i128::from(args[2].bits.div_ceil(8))
        {
            return None;
        }
        reaching(&args[0], range, external_stores, offsets, def, budget)
    }
    reaching(
        &a[0],
        (off, end, load.bits),
        external_stores,
        offsets,
        def,
        budget,
    )
}

pub(crate) fn stored_value<'a>(
    load: &Expr,
    defs: &BTreeMap<&str, &'a crate::ir::Node>,
    offsets: &BTreeMap<String, Offset>,
) -> Option<(&'a Expr, &'a crate::ir::Node)> {
    stored_value_outside(load, defs, offsets, &BTreeSet::new())
}

pub(crate) fn stored_value_outside<'a>(
    load: &Expr,
    defs: &BTreeMap<&str, &'a crate::ir::Node>,
    offsets: &BTreeMap<String, Offset>,
    external_stores: &BTreeSet<&str>,
) -> Option<(&'a Expr, &'a crate::ir::Node)> {
    let source = stack_source(
        load,
        external_stores,
        offsets,
        &|v| defs.get(v).copied(),
        &mut 96,
    )?;
    let store = source.unique_store()?;
    let Term::Apply(_, args) = &store.expr.term else {
        return None;
    };
    Some((&args[2], store))
}
