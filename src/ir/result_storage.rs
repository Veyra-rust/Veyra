//! Byte-range evidence for stores through the entry x8 and for loads after a call.
//! Memory SSA determines which writes can reach a read; address equality alone
//! is insufficient when a caller reuses a stack slot.
use super::{Expr, IrBlock, Node, Term};
use crate::frame::{self, Offset};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Field {
    pub offset: u64,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Storage {
    /// Some paths or records exceeded the analysis budget or left the recovered CFG.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub incomplete: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub caller_reads: Vec<CallerRead>,
    pub entry_address: Expr,
    pub provenance: String,
    pub byte_size: Option<u64>,
    pub fields: Vec<Field>,
    pub writes: Vec<Write>,
    pub exits: Vec<StorageExit>,
}
impl Storage {
    pub(crate) fn new(byte_size: Option<u64>, mut fields: Vec<Field>) -> Self {
        let incomplete = fields.len() > 128;
        fields.truncate(128);
        if incomplete {
            // Omitted members may overlap any of the retained named fields.
            for field in &mut fields {
                field.name = None;
            }
        }
        Self {
            incomplete,
            caller_reads: vec![],
            entry_address: Expr {
                bits: 64,
                term: Term::Value("x8_in".into()),
            },
            provenance: if byte_size.is_some() {
                "DWARF return layout and Darwin ARM64 ABI"
            } else {
                "writes through incoming x8 (observed)"
            }
            .into(),
            byte_size,
            fields,
            writes: vec![],
            exits: vec![],
        }
    }
    fn contains(&self, off: u64, size: u64) -> bool {
        if let Some(n) = self.byte_size {
            return off.checked_add(size).is_some_and(|end| end <= n);
        }
        self.fields.iter().any(|f| {
            off >= f.offset
                && u128::from(off) + u128::from(size) <= u128::from(f.offset) + u128::from(f.size)
        })
    }
    fn field(&self, off: u64, size: u64) -> Option<String> {
        let mut fields = self
            .fields
            .iter()
            .filter(|f| overlaps(f.offset, f.size, off, size));
        let f = fields.next()?;
        (fields.next().is_none() && f.offset == off && f.size == size)
            .then(|| f.name.clone())
            .flatten()
    }
}
fn overlaps(a: u64, an: u64, b: u64, bn: u64) -> bool {
    u128::from(a) < u128::from(b) + u128::from(bn) && u128::from(b) < u128::from(a) + u128::from(an)
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Write {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub value_uncertain: bool,
    pub function: u64,
    pub block: u64,
    pub instruction: u64,
    pub ir: String,
    pub value: Expr,
    pub definition_instructions: BTreeSet<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub via_calls: Vec<u64>,
    pub offset: u64,
    pub size: u64,
}
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct PathEdge {
    pub function: u64,
    pub predecessor: String,
    pub join_block: u64,
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reaching {
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub unwritten_paths: BTreeSet<PathEdge>,
    pub definitions: Vec<Write>,
    pub may_be_unwritten: bool,
    pub unknown: bool,
}
impl Reaching {
    fn unknown() -> Self {
        Self {
            unknown: true,
            ..Self::default()
        }
    }
    fn merge(&mut self, other: Self) {
        self.unknown |= other.unknown;
        self.unwritten_paths.extend(other.unwritten_paths);
        self.may_be_unwritten |= other.may_be_unwritten;
        for d in other.definitions {
            if !self.definitions.contains(&d) {
                if self.definitions.len() >= 16 {
                    self.unknown = true;
                    break;
                }
                self.definitions.push(d);
            }
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Range {
    #[serde(flatten)]
    pub field: Field,
    #[serde(flatten)]
    pub reaching: Reaching,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StorageExit {
    pub instruction: u64,
    pub block: u64,
    pub memory_ssa: String,
    pub ranges: Vec<Range>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Access {
    pub ir: String,
    pub instruction: u64,
    pub block: u64,
    pub kind: String,
    #[serde(flatten)]
    pub field: Field,
    /// None identifies the function's own incoming result storage.
    pub call_site: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reaching: Option<Reaching>,
    /// Byte runs with equal reaching definitions when a read spans several writes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub byte_pieces: Vec<BytePiece>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BytePiece {
    pub offset: u64,
    pub size: u64,
    #[serde(flatten)]
    pub reaching: Reaching,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CallerRead {
    pub caller: u64,
    #[serde(flatten)]
    pub access: Access,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Address {
    pub base: String,
    #[serde(rename = "offset")]
    pub off: i64,
}
impl Address {
    fn entry(name: &str) -> Self {
        Self {
            base: name.into(),
            off: 0,
        }
    }
    fn relative(&self, base: &Self) -> Option<u64> {
        (self.base == base.base)
            .then(|| self.off.checked_sub(base.off)?.try_into().ok())
            .flatten()
    }
    pub(super) fn private(&self, size: u64) -> bool {
        self.base == "sp_in" && i128::from(self.off) + i128::from(size) <= 0
    }
    fn disjoint(&self, size: u64, other: &Self, n: u64, result_pointer_known: bool) -> bool {
        if self.base == other.base {
            i128::from(self.off) + i128::from(size) <= i128::from(other.off)
                || i128::from(other.off) + i128::from(n) <= i128::from(self.off)
        } else {
            // An incoming result object belongs to the caller. A callee's
            // private frame allocation is distinct from that live object.
            result_pointer_known
                && ((self.private(size) && other.base == "x8_in" && other.off >= 0)
                    || (other.private(n) && self.base == "x8_in" && self.off >= 0))
        }
    }
}
pub(super) struct Analysis<'a> {
    entry: u64,
    pub(super) result_pointer_known: bool,
    pub(super) incoming_pointers: BTreeMap<String, String>,
    pub(super) defs: BTreeMap<&'a str, (&'a Node, u64)>,
    pub(super) stack: BTreeMap<String, Offset>,
}
fn args<'a>(e: &'a Expr, op: &str) -> Option<&'a [Expr]> {
    if let Term::Apply(f, a) = &e.term
        && f == op
    {
        Some(a)
    } else {
        None
    }
}
fn value(e: &Expr) -> Option<&str> {
    if let Term::Value(v) = &e.term {
        Some(v)
    } else {
        None
    }
}
fn step(budget: &mut usize) -> Option<()> {
    *budget = budget.checked_sub(1)?;
    Some(())
}
impl<'a> Analysis<'a> {
    pub(super) fn new(entry: u64, blocks: &'a [IrBlock]) -> Self {
        let defs = blocks
            .iter()
            .flat_map(|b| {
                b.nodes.iter().flat_map(move |n| {
                    n.dest
                        .iter()
                        .chain(&n.outputs)
                        .map(move |d| (d.as_str(), (n, b.address)))
                })
            })
            .collect();
        Self {
            entry,
            result_pointer_known: true,
            incoming_pointers: BTreeMap::new(),
            defs,
            stack: frame::offsets(blocks, "sp_in"),
        }
    }
    pub(super) fn load_evidence(&self, e: &Expr, offset: u64) -> (Reaching, Vec<BytePiece>) {
        if let Some(a) = args(e, "load").or_else(|| args(e, "stack_argument"))
            && let Some(token) = value(&a[0])
            && let Some(addr) = self.address(&a[1], &mut 96)
        {
            return self.read_access(token, &addr, offset, u64::from(e.bits.div_ceil(8)));
        }
        (Reaching::unknown(), vec![])
    }

    // Unknown SSA values can still identify a base for an exact same-value
    // comparison. Distinct symbolic bases are never assumed disjoint.
    pub(super) fn address(&self, e: &Expr, budget: &mut usize) -> Option<Address> {
        step(budget)?;
        if e.bits != 64 {
            return None;
        }
        if let Offset::Known(off) = frame::affine(e, &self.stack, "sp_in") {
            return Some(Address {
                base: "sp_in".into(),
                off,
            });
        }
        match &e.term {
            Term::Value(v) => {
                if let Some(base) = self.incoming_pointers.get(v) {
                    return Some(Address::entry(base));
                }
                if let Some((n, _)) = self.defs.get(v.as_str())
                    && n.dest.as_ref() == Some(v)
                    && let Some(p) = self.address(&n.expr, budget)
                {
                    return Some(p);
                }
                Some(Address::entry(v))
            }
            Term::Apply(op, a) if op == "or" => {
                // Darwin aligns entry SP to 16. Only its low four bits are known.
                let Term::Constant(mask @ 0..=15) = a[1].term else {
                    return None;
                };
                let mut p = self.address(&a[0], budget)?;
                if p.base != "sp_in" {
                    return None;
                }
                p.off |= mask as i64;
                Some(p)
            }
            Term::Apply(op, a) if matches!(op.as_str(), "add" | "sub") => {
                let Term::Constant(c) = a[1].term else {
                    return None;
                };
                let mut p = self.address(&a[0], budget)?;
                p.off = if op == "add" {
                    p.off.checked_add(c as i64)?
                } else {
                    p.off.checked_sub(c as i64)?
                };
                Some(p)
            }
            Term::Apply(op, a) if matches!(op.as_str(), "load" | "stack_argument") => {
                let (saved, _) = self.spill(a, e.bits, budget)?;
                self.address(saved, budget)
            }
            Term::Apply(op, a) if op == "phi" => {
                let fst = self.address(a.first()?, budget)?;
                a[1..]
                    .iter()
                    .all(|x| self.address(x, budget).as_ref() == Some(&fst))
                    .then_some(fst)
            }
            _ => None,
        }
    }
    fn spill(&self, a: &[Expr], bits: u16, budget: &mut usize) -> Option<(&'a Expr, &'a Node)> {
        let (e, n, delta) = self.spill_slice(a, 0, bits, budget)?;
        (delta == 0 && e.bits == bits).then_some((e, n))
    }
    pub(super) fn spill_slice(
        &self,
        a: &[Expr],
        skip: u16,
        bits: u16,
        budget: &mut usize,
    ) -> Option<(&'a Expr, &'a Node, u16)> {
        let Offset::Known(off) = frame::affine(&a[1], &self.stack, "sp_in") else {
            return None;
        };
        let address = Address {
            base: "sp_in".into(),
            off: off.checked_add(i64::from(skip))?,
        };
        let size = u64::from(bits.div_ceil(8));
        if !address.private(size) {
            return None;
        }
        let mut mem = value(&a[0])?;
        loop {
            step(budget)?;
            let (n, _) = *self.defs.get(mem)?;
            let store = args(&n.expr, "store")?;
            let dst = self.address(&store[1], budget)?;
            if let Some(delta) = address.relative(&dst)
                && delta.checked_add(size)? <= u64::from(store[2].bits / 8)
            {
                return Some((&store[2], n, delta.try_into().ok()?));
            }
            if !address.disjoint(
                size,
                &dst,
                u64::from(store[2].bits.div_ceil(8)),
                self.result_pointer_known,
            ) {
                return None;
            }
            mem = value(&store[0])?;
        }
    }
    fn expand(&self, e: &Expr, pcs: &mut BTreeSet<u64>, budget: &mut usize) -> Expr {
        if step(budget).is_none() {
            return e.clone();
        }
        if let Some(v) = value(e)
            && let Some((n, _)) = self.defs.get(v)
            && n.kind == "assign"
        {
            pcs.extend(&n.sources);
            return self.expand(&n.expr, pcs, budget);
        }
        if let Term::Apply(op, a) = &e.term {
            if op == "load" {
                if let Some((saved, n)) = self.spill(a, e.bits, budget) {
                    pcs.extend(&n.sources);
                    return self.expand(saved, pcs, budget);
                }
            } else if op != "phi" {
                return Expr::op(
                    op,
                    e.bits,
                    a.iter().map(|v| self.expand(v, pcs, budget)).collect(),
                );
            }
        }
        e.clone()
    }
    fn write(&self, n: &Node, block: u64, off: u64, e: &Expr) -> Write {
        let mut pcs = n.sources.iter().copied().collect();
        let mut expr = self.expand(e, &mut pcs, &mut 128);
        if let Term::Apply(op, a) = &expr.term
            && op == "trunc"
        {
            let mut selected = &a[0];
            while let Some(low) = super::fp_abi::low_input(selected, expr.bits) {
                selected = low;
            }
            expr = selected.clone().cast(expr.bits);
        }
        let mut value_uncertain = false;
        expr.walk(&mut |v| match &v.term {
            Term::Unknown(_) => value_uncertain = true,
            Term::Apply(op, _) if op == "load" => value_uncertain = true,
            Term::Value(id)
                if self.defs.get(id.as_str()).is_some_and(|(n, _)| {
                    matches!(n.kind.as_str(), "opaque" | "opaque_if" | "call_if")
                        || (n.kind == "call"
                            && !n.call.as_ref().is_some_and(|c| {
                                c.result_ssa.as_ref() == Some(id)
                                    || c.result_members.iter().any(|m| m.ssa == *id)
                            }))
                }) =>
            {
                value_uncertain = true
            }
            _ => {}
        });
        Write {
            value_uncertain,
            function: self.entry,
            block,
            instruction: n.sources[0],
            ir: n.id.clone(),
            offset: off,
            size: u64::from(e.bits.div_ceil(8)),
            value: expr,
            definition_instructions: pcs,
            via_calls: vec![],
        }
    }
    fn destination<'b>(&self, call: &'b Node) -> Option<(Address, &'b Storage)> {
        let (e, s) = Self::call_storage(call)?;
        Some((self.address(e, &mut 96)?, s))
    }
    fn call_storage(n: &Node) -> Option<(&Expr, &Storage)> {
        let call = n.call.as_ref()?;
        Some((
            args(&n.expr, "call")?.get(call.result_location.as_ref()?.operand)?,
            call.prototype.result_storage.as_ref()?,
        ))
    }
    fn owner(&self, token: &str, budget: &mut usize) -> Option<&'a Node> {
        step(budget)?;
        let (n, _) = *self.defs.get(token)?;
        if n.kind == "call" {
            return n.call.as_ref()?.result_location.as_ref().map(|_| n);
        }
        if let Some(a) = args(&n.expr, "store") {
            return self.owner(value(&a[0])?, budget);
        }
        let phi = args(&n.expr, "phi")?;
        let fst = self.owner(value(phi.first()?)?, budget)?;
        phi[1..]
            .iter()
            .all(|e| {
                value(e)
                    .and_then(|v| self.owner(v, budget))
                    .is_some_and(|n| n.id == fst.id)
            })
            .then_some(fst)
    }
    pub(super) fn read_access(
        &self,
        memory: &str,
        address: &Address,
        offset: u64,
        size: u64,
    ) -> (Reaching, Vec<BytePiece>) {
        let reaching = self.reaching(memory, address, size, offset, &mut 160);
        let mut pieces = Vec::<BytePiece>::new();
        if reaching.unknown && (2..=16).contains(&size) {
            let mut budget = 512;
            for i in 0..size {
                let Some(at) = address.off.checked_add(i as i64) else {
                    break;
                };
                let Some(off) = offset.checked_add(i) else {
                    break;
                };
                let byte = Address {
                    base: address.base.clone(),
                    off: at,
                };
                let source = self.reaching(memory, &byte, 1, off, &mut budget);
                if let Some(last) = pieces.last_mut()
                    && last.reaching == source
                {
                    last.size += 1;
                } else {
                    pieces.push(BytePiece {
                        offset: off,
                        size: 1,
                        reaching: source,
                    });
                }
            }
            if pieces.iter().all(|p| p.reaching.definitions.is_empty()) {
                pieces.clear();
            }
        }
        (reaching, pieces)
    }
    fn reaching(
        &self,
        token: &str,
        address: &Address,
        size: u64,
        off: u64,
        budget: &mut usize,
    ) -> Reaching {
        if step(budget).is_none() {
            return Reaching::unknown();
        }
        if token == "memory_in" {
            return Reaching {
                may_be_unwritten: true,
                ..Default::default()
            };
        }
        let Some(&(n, block)) = self.defs.get(token) else {
            return Reaching::unknown();
        };
        if let Some(a) = args(&n.expr, "store") {
            let Some(dst) = self.address(&a[1], &mut 96) else {
                return Reaching::unknown();
            };
            let nbytes = u64::from(a[2].bits.div_ceil(8));
            if let Some(delta) = address.relative(&dst)
                && delta.checked_add(size).is_some_and(|end| end <= nbytes)
                && let Some(write_offset) = off.checked_sub(delta)
            {
                return Reaching {
                    definitions: vec![self.write(n, block, write_offset, &a[2])],
                    ..Default::default()
                };
            }
            if address.disjoint(size, &dst, nbytes, self.result_pointer_known)
                && let Some(prev) = value(&a[0])
            {
                return self.reaching(prev, address, size, off, budget);
            }
            // A partially overwritten word is not the original full word.
            return Reaching::unknown();
        }
        if let Some(a) = args(&n.expr, "phi") {
            let mut r = Reaching::default();
            for (i, e) in a.iter().enumerate() {
                let mut arm = value(e).map_or_else(Reaching::unknown, |v| {
                    self.reaching(v, address, size, off, budget)
                });
                if arm.may_be_unwritten
                    && arm.unwritten_paths.is_empty()
                    && let Some(pred) = n.incoming.get(i)
                {
                    arm.unwritten_paths.insert(PathEdge {
                        function: self.entry,
                        predecessor: pred.clone(),
                        join_block: block,
                    });
                }
                r.merge(arm);
            }
            return r;
        }
        if let Some((dest, s)) = self.destination(n)
            && let Some(rel) = address.relative(&dest)
            && !s.exits.is_empty()
        {
            let mut out = Reaching {
                unknown: s.incomplete,
                ..Default::default()
            };
            for exit in &s.exits {
                let Some(range) = exit
                    .ranges
                    .iter()
                    .filter(|r| {
                        rel.checked_sub(r.field.offset)
                            .and_then(|delta| delta.checked_add(size))
                            .is_some_and(|end| end <= r.field.size)
                    })
                    .min_by_key(|r| r.field.size)
                else {
                    out.unknown = true;
                    continue;
                };
                let mut r = range.reaching.clone();
                for def in &mut r.definitions {
                    def.via_calls.insert(0, n.sources[0]);
                }
                out.merge(r);
            }
            return out;
        }
        Reaching::unknown()
    }
}

pub(crate) fn analyze(
    entry: u64,
    blocks: &[IrBlock],
    return_memory: &BTreeMap<String, String>,
    declared: Option<&Storage>,
    infer: bool,
) -> (Option<Storage>, Vec<Access>) {
    let nodes = || {
        blocks
            .iter()
            .flat_map(|b| b.nodes.iter().map(move |n| (b.address, n)))
    };
    let has_call = nodes().any(|(_, n)| Analysis::call_storage(n).is_some());
    if declared.is_none()
        && !has_call
        && !(infer
            && nodes().any(|(_, n)| {
                let mut input = false;
                n.expr.walk(&mut |v| input |= value(v) == Some("x8_in"));
                input
            }))
    {
        return (None, vec![]);
    }
    let analysis = Analysis::new(entry, blocks);
    let mut result = declared
        .cloned()
        .unwrap_or_else(|| Storage::new(None, vec![]));
    let mut accesses = vec![];
    let own = Address::entry("x8_in");
    let mut ranges = BTreeSet::new();
    let track_own = infer || declared.is_some();
    for (block, n) in nodes() {
        if result.writes.len() >= 128 || ranges.len() >= 128 {
            result.incomplete = true;
            break;
        }
        if track_own
            && let Some((base, child)) = analysis.destination(n)
            && let Some(off) = base.relative(&own)
        {
            // A normal call can forward the original pointer without ever
            // writing x8 in the wrapper. Keep the callee's defining sites.
            for f in &child.fields {
                if let Some(at) = off.checked_add(f.offset)
                    && (declared.is_none() || result.contains(at, f.size))
                {
                    ranges.insert((at, f.size));
                }
            }
        }
        n.expr.walk(&mut |e| {
            let Term::Apply(op, a) = &e.term else { return };
            let write = op == "store";
            if !write && op != "load" {
                return;
            }
            let Some(addr) = analysis.address(&a[1], &mut 96) else {
                return;
            };
            let size = u64::from(if write { a[2].bits } else { e.bits }.div_ceil(8));
            if size == 0 {
                return;
            }
            if write
                && track_own
                && let Some(off) = addr.relative(&own)
                && (declared.is_none() || result.contains(off, size))
            {
                ranges.insert((off, size));
                let def = analysis.write(n, block, off, &a[2]);
                let field = Field {
                    offset: off,
                    size,
                    name: result.field(off, size),
                };
                accesses.push(Access {
                    ir: n.id.clone(),
                    instruction: n.sources[0],
                    block,
                    kind: "store".into(),
                    field,
                    call_site: None,
                    reaching: None,
                    byte_pieces: vec![],
                });
                result.writes.push(def);
            }
            if has_call
                && let Some(mem) = value(&a[0])
                && let Some(call) = analysis.owner(mem, &mut 128)
                && let Some((base, storage)) = analysis.destination(call)
                && let Some(off) = addr.relative(&base)
                && storage.contains(off, size)
            {
                let field = Field {
                    offset: off,
                    size,
                    name: storage.field(off, size),
                };
                let (reaching, byte_pieces) = if write {
                    (None, Vec::new())
                } else {
                    let (r, pieces) = analysis.read_access(mem, &addr, off, size);
                    (Some(r), pieces)
                };
                accesses.push(Access {
                    ir: n.id.clone(),
                    instruction: n.sources[0],
                    block,
                    kind: op.clone(),
                    field,
                    call_site: Some(call.sources[0]),
                    reaching,
                    byte_pieces,
                });
            }
        });
    }
    if declared.is_none() && ranges.is_empty() {
        return (None, accesses);
    }
    if declared.is_none() {
        result.fields = ranges
            .iter()
            .map(|&(offset, size)| Field {
                offset,
                size,
                name: None,
            })
            .collect();
    }
    ranges.extend(result.fields.iter().map(|f| (f.offset, f.size)));
    let mut records = 512usize;
    for (block, n) in nodes() {
        let Some(token) = return_memory.get(&n.id) else {
            continue;
        };
        if records < ranges.len().max(1) {
            result.incomplete = true;
            break;
        }
        records -= ranges.len().max(1);
        let mut exit = StorageExit {
            instruction: n.sources[0],
            block,
            memory_ssa: token.clone(),
            ranges: vec![],
        };
        for &(off, size) in &ranges {
            let Ok(displacement) = i64::try_from(off) else {
                continue;
            };
            let address = Address {
                base: own.base.clone(),
                off: displacement,
            };
            let reaching = analysis.reaching(token, &address, size, off, &mut 160);
            exit.ranges.push(Range {
                field: Field {
                    offset: off,
                    size,
                    name: result.field(off, size),
                },
                reaching,
            });
        }
        result.exits.push(exit);
    }
    (Some(result), accesses)
}
