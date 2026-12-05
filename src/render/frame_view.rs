//! Presentation-only projection of a private AArch64 frame record, before DCE.
//! Addresses are signed offsets from the incoming SP. Every access is checked
//! at byte granularity, including individual lanes of an LDP/STP.
use super::{ArgumentCopy, FrameOmission};
use crate::{
    analysis::Function,
    frame::{self, Offset},
    ir::{Expr, Node, Program, Term},
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

type Offsets = BTreeMap<String, Offset>;

fn offset(e: &Expr, offsets: &Offsets) -> Option<i64> {
    match frame::affine(e, offsets, "sp_in") {
        Offset::Known(off) => Some(off),
        _ => None,
    }
}

fn value(e: &Expr) -> Option<&str> {
    if let Term::Value(s) = &e.term {
        Some(s)
    } else {
        None
    }
}

fn reg(n: &Node) -> &str {
    n.dest
        .as_deref()
        .unwrap_or("")
        .split('_')
        .next()
        .unwrap_or("")
}

fn stack_value(e: &Expr, offsets: &Offsets) -> bool {
    let mut found = false;
    e.walk(&mut |e| {
        if let Some(s) = value(e) {
            found |= s == "sp_in" || matches!(offsets.get(s), Some(Offset::Known(_)));
        }
    });
    found
}

// Accept stack pointers as addresses and return-authentication modifiers.
// A stack value used as data, an indexed stack address, or an opaque effect
// could make a saved slot observable through an alias.
pub(super) fn safe_expr(e: &Expr, offsets: &Offsets) -> bool {
    match &e.term {
        Term::Apply(op, a) if matches!(op.as_str(), "load" | "store") => {
            (!stack_value(&a[1], offsets) || offset(&a[1], offsets).is_some())
                && a.iter().skip(2).all(|v| safe_expr(v, offsets))
        }
        Term::Apply(op, a)
            if matches!(
                op.as_str(),
                "ptrauth_sign_ib" | "ptrauth_auth_ib" | "ptrauth_sign_ia" | "ptrauth_auth_ia"
            ) && a.len() == 2 =>
        {
            safe_expr(&a[0], offsets)
                && (!stack_value(&a[1], offsets) || offset(&a[1], offsets).is_some())
        }
        Term::Apply(_, a) => a.iter().all(|v| safe_expr(v, offsets)),
        _ => !stack_value(e, offsets),
    }
}

struct Save {
    off: i64,
    store: String,
    saved: Expr,
    pc: u64,
    restores: BTreeSet<String>,
}

fn isolated(p: &Program, off: i64, bits: u16) -> bool {
    let end = i128::from(off) + i128::from(bits.div_ceil(8));
    !p.frame.slots.iter().any(|s| {
        (s.offset, s.bits) != (off, bits)
            && i128::from(s.offset) < end
            && i128::from(s.offset) + i128::from(s.bits.div_ceil(8)) > i128::from(off)
    })
}

fn record(p: &Program, offsets: &Offsets) -> Option<[Save; 2]> {
    let entry = p.blocks.iter().find(|b| b.address == p.entry)?;
    let mut signed = BTreeSet::new();
    let mut saves = BTreeMap::new();
    for n in entry
        .nodes
        .iter()
        .take_while(|n| !matches!(n.kind.as_str(), "call" | "branch" | "opaque"))
    {
        let Term::Apply(op, a) = &n.expr.term else {
            continue;
        };
        if reg(n) == "x30"
            && matches!(op.as_str(), "ptrauth_sign_ia" | "ptrauth_sign_ib")
            && value(&a[0]) == Some("x30_in")
            && offset(&a[1], offsets) == Some(0)
        {
            signed.insert(n.dest.as_deref()?);
        }
        if op != "store" {
            continue;
        }
        let register = match value(&a[2]) {
            Some("x29_in") => "x29",
            Some(s) if s == "x30_in" || signed.contains(s) => "x30",
            _ => continue,
        };
        let off = offset(&a[1], offsets)?;
        if off >= 0
            || off.unsigned_abs() > p.frame.observed_stack_depth
            || off % 8 != 0
            || a[2].bits != 64
            || !isolated(p, off, 64)
            || saves.contains_key(register)
        {
            return None;
        }
        saves.insert(
            register,
            Save {
                off,
                store: n.id.clone(),
                saved: a[2].clone(),
                pc: n.sources[0],
                restores: BTreeSet::new(),
            },
        );
    }
    let mut pair = [saves.remove("x29")?, saves.remove("x30")?];
    if pair[0].off.checked_add(8)? != pair[1].off {
        return None;
    }
    for (block, n) in p
        .blocks
        .iter()
        .flat_map(|b| b.nodes.iter().map(move |n| (b.address, n)))
    {
        if matches!(n.kind.as_str(), "opaque" | "opaque_if" | "call_if") {
            return None;
        }
        if matches!(reg(n), "sp" | "x29" | "transfer") && offset(&n.expr, offsets).is_some() {
            continue;
        }
        if reg(n) == "sp" {
            return None;
        }
        if n.kind == "phi" {
            if stack_value(&n.expr, offsets) {
                return None;
            }
            continue;
        }
        if !safe_expr(&n.expr, offsets) {
            return None;
        }
        let mut safe = true;
        n.expr.walk(&mut |e| {
            let Term::Apply(op, a) = &e.term else { return };
            if !matches!(op.as_str(), "load" | "store") {
                return;
            }
            let Some(off) = offset(&a[1], offsets) else {
                return;
            };
            for (save, r) in pair.iter_mut().zip(["x29", "x30"]) {
                if off == save.off && n.id != save.store {
                    if (block != p.entry || n.sources[0] > save.pc)
                        && op == "load"
                        && std::ptr::eq(e, &n.expr)
                        && e.bits == 64
                        && reg(n) == r
                    {
                        save.restores.insert(n.id.clone());
                    } else {
                        safe = false
                    }
                }
            }
        });
        if !safe {
            return None;
        }
    }
    pair.iter().all(|s| !s.restores.is_empty()).then_some(pair)
}

// Must analysis: a join retains only facts established on every incoming edge.
// A trap can exit with a live frame. Returns and transfers out must restore it.
fn balanced(f: &Function, p: &Program, offsets: &Offsets, pair: &[Save; 2]) -> bool {
    const SP: u8 = 1;
    const FP: u8 = 2;
    const LR: u8 = 4;
    const ALLOCATED: u8 = 8;
    const SAVED_FP: u8 = 16;
    const SAVED_LR: u8 = 32;
    const LINKED: u8 = 64;
    let allocating: BTreeSet<_> = p
        .blocks
        .iter()
        .flat_map(|b| &b.nodes)
        .filter(|n| {
            reg(n) == "sp" && offset(&n.expr, offsets).is_some_and(|off| off <= pair[0].off)
        })
        .map(|n| n.sources[0])
        .collect();
    let indexes: BTreeMap<_, _> = p
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.address, i))
        .collect();
    let start = indexes[&p.entry];
    let mut incoming = vec![None; p.blocks.len()];
    incoming[start] = Some(SP);
    let mut work = VecDeque::from([start]);
    while let Some(i) = work.pop_front() {
        let block = &p.blocks[i];
        let mut state = incoming[i].unwrap();
        for n in &block.nodes {
            if n.kind == "phi" {
                continue;
            }
            if n.kind == "call" {
                let Some(call) = &n.call else { return false };
                if call.prototype.observed_caller_stack
                    || (!call.prototype.register_arguments_only && state & LINKED == 0)
                {
                    return false;
                }
                state &= !LR
            }
            for (save, bit) in pair.iter().zip([SAVED_FP, SAVED_LR]) {
                if n.id == save.store {
                    // Preindexed STP records the writeback after its two stores in IR.
                    if state & ALLOCATED == 0 && !allocating.contains(&n.sources[0]) {
                        return false;
                    }
                    state |= bit;
                }
                if save.restores.contains(&n.id) && state & bit == 0 {
                    return false;
                }
            }
            let (bit, established) = match reg(n) {
                "sp" => {
                    let off = offset(&n.expr, offsets);
                    if off.is_some_and(|off| off <= pair[0].off) {
                        state |= ALLOCATED;
                    } else {
                        state &= !(ALLOCATED | SAVED_FP | SAVED_LR);
                    }
                    (SP, off == Some(0))
                }
                "x29" => {
                    if offset(&n.expr, offsets) == Some(pair[0].off) {
                        state |= LINKED
                    } else {
                        state &= !LINKED
                    }
                    (FP, pair[0].restores.contains(&n.id))
                }
                "x30" => {
                    let auth = matches!(&n.expr.term, Term::Apply(op, a) if matches!(op.as_str(), "ptrauth_auth_ib" | "ptrauth_auth_ia") && a.first().and_then(value).is_some_and(|v| v.starts_with("x30_")));
                    (
                        LR,
                        pair[1].restores.contains(&n.id) || (auth && state & LR != 0),
                    )
                }
                _ => continue,
            };
            state &= !bit;
            if established {
                state |= bit
            }
        }
        let returns = block.nodes.last().is_some_and(|n| n.kind == "return");
        let trap = block.nodes.last().is_some_and(|n| n.kind == "stop");
        if returns || block.edges.iter().any(|e| !e.local) {
            if state & (SP | FP | LR) != SP | FP | LR {
                return false;
            }
        } else if block.edges.is_empty() && !trap {
            return false;
        }
        for edge in &f.blocks[i].edges {
            if edge.local {
                let Some(j) = edge.target.and_then(|t| indexes.get(&t).copied()) else {
                    return false;
                };
                // Re-entering the prologue could save a different register value.
                if j == start {
                    return false;
                }
                let facts = incoming[j].map_or(state, |old| old & state);
                if incoming[j] != Some(facts) {
                    incoming[j] = Some(facts);
                    work.push_back(j);
                }
            }
        }
    }
    true
}

// Fold an immediate round trip of an incoming scalar into its consumer.
// Both memory instructions remain in the consumer's provenance. The caller
// must have a private frame and every outgoing call must use register arguments.
struct Copy {
    store_id: String,
    replacement: Expr,
    trace: ArgumentCopy,
}

fn argument_copies(p: &Program, offsets: &Offsets) -> BTreeMap<String, Copy> {
    let mut copies = BTreeMap::new();
    let [block] = p.blocks.as_slice() else {
        return copies;
    };
    if p.frame.slots.len() > 128
        || block.nodes.iter().any(|n| {
            n.kind == "call"
                && !n
                    .call
                    .as_ref()
                    .is_some_and(|c| c.prototype.register_arguments_only)
        })
    {
        return copies;
    }
    let mut uses = BTreeMap::<String, Option<&Node>>::new();
    for n in &block.nodes {
        n.expr.walk(&mut |e| {
            if let Some(ssa) = value(e) {
                uses.entry(ssa.to_owned())
                    .and_modify(|user| *user = None)
                    .or_insert(Some(n));
            }
        });
    }
    fn consuming_call<'a>(
        mut def: &'a Node,
        uses: &BTreeMap<String, Option<&'a Node>>,
    ) -> Option<u64> {
        for _ in 0..4 {
            let user = (*uses.get(def.dest.as_ref()?)?)?;
            if user.call.is_some() {
                return Some(user.sources[0]);
            }
            if user.kind != "assign" || crate::ir::must_evaluate(&user.expr) {
                break;
            }
            def = user;
        }
        None
    }
    for nodes in block.nodes.windows(2) {
        let (store, read) = (&nodes[0], &nodes[1]);
        let Term::Apply(op, a) = &store.expr.term else {
            continue;
        };
        if op != "store"
            || read.kind != "assign"
            || store.sources[0].checked_add(4) != Some(read.sources[0])
        {
            continue;
        }
        let input = match &a[2].term {
            Term::Apply(op, v) if op == "trunc" => value(&v[0]),
            _ => value(&a[2]),
        };
        if !input.is_some_and(|s| {
            [
                "x0_in", "x1_in", "x2_in", "x3_in", "x4_in", "x5_in", "x6_in", "x7_in",
            ]
            .contains(&s)
        }) {
            continue;
        }
        let Some(off) = offset(&a[1], offsets) else {
            continue;
        };
        let bits = a[2].bits;
        if off >= 0
            || !isolated(p, off, bits)
            || !p.frame.slots.iter().any(|s| {
                s.offset == off
                    && s.bits == bits
                    && s.reads.len() == 1
                    && s.reads.contains(&read.sources[0])
                    && s.writes.len() == 1
                    && s.writes.contains(&store.sources[0])
            })
        {
            continue;
        }
        let mut expr = read.expr.clone();
        let load = match &mut expr.term {
            Term::Apply(op, v) if op == "zext" && v.len() == 1 => &mut v[0],
            _ => &mut expr,
        };
        if let Term::Apply(op, args) = &load.term
            && op == "load"
            && load.bits == bits
            && value(&args[0]) == store.dest.as_deref()
            && offset(&args[1], offsets) == Some(off)
            && let Some(call) = consuming_call(read, &uses)
        {
            *load = a[2].clone();
            copies.insert(
                read.id.clone(),
                Copy {
                    store_id: store.id.clone(),
                    replacement: expr,
                    trace: ArgumentCopy {
                        entry_sp_offset: off,
                        bits,
                        store: store.sources[0],
                        load: read.sources[0],
                        call,
                    },
                },
            );
        }
    }
    copies
}

pub(super) fn project(f: &Function, p: &mut Program) -> (Vec<FrameOmission>, Vec<ArgumentCopy>) {
    if p.frame.observed_stack_depth == 0 {
        return Default::default();
    }
    let offsets = frame::offsets(&p.blocks, "sp_in");
    let Some(pair) = record(p, &offsets) else {
        return Default::default();
    };
    if !balanced(f, p, &offsets, &pair) {
        return Default::default();
    }
    let copies = argument_copies(p, &offsets);
    let copy_stores: BTreeSet<_> = copies.values().map(|c| c.store_id.as_str()).collect();
    let mut candidates = Vec::new();
    let mut memory = BTreeMap::new();
    for n in p.blocks.iter_mut().flat_map(|b| &mut b.nodes) {
        if let Some(copy) = copies.get(&n.id) {
            n.origins.push(copy.store_id.clone());
            n.sources.push(copy.trace.store);
            n.expr = copy.replacement.clone();
            continue;
        }
        let restore = pair.iter().find(|s| s.restores.contains(&n.id));
        let reason = if pair.iter().any(|s| s.store == n.id) || copy_stores.contains(n.id.as_str())
        {
            let Term::Apply(_, a) = &n.expr.term else {
                unreachable!()
            };
            if let (Some(dst), Some(src)) = (&n.dest, value(&a[0])) {
                memory.insert(
                    dst.clone(),
                    memory.get(src).cloned().unwrap_or_else(|| src.to_owned()),
                );
            }
            if copy_stores.contains(n.id.as_str()) {
                continue;
            }
            "save frame record"
        } else if let Some(s) = restore {
            n.expr = s.saved.clone();
            "restore frame record"
        } else if matches!(reg(n), "sp" | "x29" | "transfer") && offset(&n.expr, &offsets).is_some()
        {
            if reg(n) == "sp" && offset(&n.expr, &offsets) == Some(0) {
                n.expr = Expr {
                    bits: 64,
                    term: Term::Value("sp_in".into()),
                };
            }
            "frame address or stack adjustment"
        } else {
            continue;
        };
        candidates.push(FrameOmission {
            instruction: n.sources[0],
            ir: n.id.clone(),
            reason: reason.into(),
        });
    }
    fn bypass(e: &mut Expr, memory: &BTreeMap<String, String>) {
        match &mut e.term {
            Term::Value(s) => {
                if let Some(src) = memory.get(s) {
                    *s = src.clone()
                }
            }
            Term::Apply(_, a) => {
                for x in a {
                    bypass(x, memory)
                }
            }
            _ => {}
        }
    }
    for b in &mut p.blocks {
        b.nodes
            .retain(|n| n.dest.as_ref().is_none_or(|d| !memory.contains_key(d)));
        for n in &mut b.nodes {
            bypass(&mut n.expr, &memory)
        }
    }
    (candidates, copies.into_values().map(|c| c.trace).collect())
}
