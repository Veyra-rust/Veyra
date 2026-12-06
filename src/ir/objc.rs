//! Recover the dispatch ABI without assigning a concrete Objective-C implementation.
use super::{Abi, Expr, Node, Program, Term, stack_args};
use crate::{
    calls::{Argument, Interfaces, Prototype, Scalar},
    debug_types::Index,
    frame,
    image::Image,
    macho::objc::Dispatch,
    runtime::MethodEncoding,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Message {
    pub instruction: u64,
    pub dispatch: Dispatch,
    pub target_expression: Option<Expr>,
    pub target_operand: Option<usize>,
    pub receiver: Expr,
    pub receiver_origin: Option<Expr>,
    pub selector_origin: Option<Expr>,
    pub receiver_class: Option<String>,
    pub selector: Option<String>,
    pub selector_expression: Expr,
    pub selector_reference: Option<u64>,
    pub explicit_arguments: Vec<Expr>,
    pub prototype_status: PrototypeStatus,
    pub declaration_dies: Vec<usize>,
    pub encodings: Vec<MethodEncoding>,
    pub sources: Vec<u64>,
}
impl Message {
    pub(crate) fn new(pc: u64, d: &Dispatch) -> Self {
        Self {
            instruction: pc,
            dispatch: d.clone(),
            target_expression: None,
            target_operand: None,
            receiver: Expr::reg("x0", 64),
            receiver_origin: None,
            selector_origin: None,
            receiver_class: None,
            selector: d.stub_selector.clone(),
            selector_expression: Expr::reg("x1", 64),
            selector_reference: d.stub_selref,
            explicit_arguments: vec![],
            prototype_status: PrototypeStatus::Unknown,
            declaration_dies: vec![],
            encodings: vec![],
            sources: d
                .stub_instructions
                .iter()
                .chain(&d.pointer_instructions)
                .copied()
                .collect(),
        }
    }
    pub(super) fn inputs(&mut self) {
        self.receiver = Expr::reg("x0", 64);
        self.selector_expression = match self.dispatch.stub_selref {
            Some(slot) => Expr::op("load", 64, vec![Expr::reg("memory", 0), Expr::c(slot, 64)]),
            None => Expr::reg("x1", 64),
        };
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Integer {
    pub bits: u16,
    pub kind: char,
}
impl Integer {
    pub fn new(bits: u16, kind: char) -> Self {
        Self { bits, kind }
    }
    fn name(self) -> &'static str {
        match (self.bits, self.kind) {
            (_, 'b') => "bool",
            (8, 's') => "signed char",
            (8, _) => "unsigned char",
            (16, 's') => "short",
            (16, _) => "unsigned short",
            (32, 's') => "int",
            (32, _) => "unsigned int",
            (64, 's') => "long long",
            _ => "unsigned long long",
        }
    }
}
fn encoding(s: &str) -> Option<Vec<Integer>> {
    let mut codes = Vec::new();
    let mut input = s.bytes().peekable();
    while let Some(mut c) = input.next() {
        while b"rnNoORV".contains(&c) {
            c = input.next()?;
        }
        codes.push(c);
        while input.peek().is_some_and(u8::is_ascii_digit) {
            input.next();
        }
    }
    let [ret, b'@', b':', args @ ..] = codes.as_slice() else {
        return None;
    };
    std::iter::once(ret)
        .chain(args)
        .map(|c| {
            Some(match c {
                b'c' => Integer::new(8, 's'),
                b'C' => Integer::new(8, 'u'),
                b'B' => Integer::new(8, 'b'),
                b's' => Integer::new(16, 's'),
                b'S' => Integer::new(16, 'u'),
                b'i' | b'l' => Integer::new(32, 's'),
                b'I' | b'L' => Integer::new(32, 'u'),
                b'q' => Integer::new(64, 's'),
                b'Q' => Integer::new(64, 'u'),
                _ => return None,
            })
        })
        .collect()
}

fn runtime_proto(selector: &str, types: &[Integer]) -> Prototype {
    let ret = types[0];
    let mut p = Prototype {
        name: selector.into(),
        provenance: "compatible Objective-C runtime type encodings (inferred)".into(),
        return_type: Some(Scalar {
            name: ret.name().into(),
            bits: ret.bits,
            pointer: false,
            pointer_die: None,
            floating_point: false,
        }),
        // Runtime encodings describe the named prefix and cannot rule out an ellipsis.
        ..Default::default()
    };
    let mut stack = Some(0);
    for (pos, (name, bits)) in [("id", 64), ("SEL", 64)]
        .into_iter()
        .chain(types[1..].iter().map(|i| (i.name(), i.bits)))
        .enumerate()
    {
        if pos < 8 {
            let register = format!("x{pos}");
            p.parameters.push(Argument {
                source_position: Some(pos),
                field: None,
                offset: None,
                abi_register: crate::calls::view(&register, bits),
                position: pos,
                register,
                bits,
                pointer: pos < 2,
                pointer_die: None,
                name: None,
                type_name: Some(name.into()),
            });
        } else {
            let size = u64::from(bits / 8);
            let offset =
                stack_args::allocate(&mut stack, size, size).expect("bounded integer encoding");
            p.stack_parameters.push(stack_args::Parameter::declared(
                pos, pos, offset, bits, false, None, None,
            ));
        }
    }
    p
}

fn incoming(reg: &str) -> Expr {
    Expr {
        bits: 64,
        term: Term::Value(format!("{reg}_in")),
    }
}
enum Origin<'a> {
    Incoming(&'a str),
    Constant(u64),
    Load(u64),
}
struct Trace<'a> {
    defs: BTreeMap<&'a str, &'a Node>,
    offsets: BTreeMap<String, frame::Offset>,
}
impl<'a> Trace<'a> {
    fn new(blocks: &'a [super::IrBlock]) -> Self {
        Self {
            defs: blocks
                .iter()
                .flat_map(|b| &b.nodes)
                .filter_map(|n| Some((n.dest.as_deref()?, n)))
                .collect(),
            offsets: frame::offsets(blocks, "sp_in"),
        }
    }
    fn origin(
        &self,
        e: &'a Expr,
        sites: &mut BTreeSet<u64>,
        budget: &mut usize,
    ) -> Option<Origin<'a>> {
        *budget = budget.checked_sub(1)?;
        match &e.term {
            Term::Value(v) if v.ends_with("_in") => Some(Origin::Incoming(v.strip_suffix("_in")?)),
            Term::Value(v) => {
                let n = self.defs.get(v.as_str())?;
                sites.extend(&n.sources);
                self.origin(&n.expr, sites, budget)
            }
            Term::Constant(c) => Some(Origin::Constant(*c)),
            Term::Apply(op, a) if op == "load" && a.len() == 2 => {
                if let Some((stored, store)) = frame::stored_value(e, &self.defs, &self.offsets) {
                    sites.extend(&store.sources);
                    self.origin(stored, sites, budget)
                } else if let Origin::Constant(addr) = self.origin(&a[1], sites, budget)? {
                    (e.bits == 64).then_some(Origin::Load(addr))
                } else {
                    None
                }
            }
            Term::Apply(op, a) if op == "add" && a.len() == 2 => {
                match (
                    self.origin(&a[0], sites, budget),
                    self.origin(&a[1], sites, budget),
                ) {
                    (Some(Origin::Constant(x)), Some(Origin::Constant(y))) => {
                        Some(Origin::Constant(x.wrapping_add(y)))
                    }
                    _ => None,
                }
            }
            Term::Apply(op, a) if matches!(op.as_str(), "zext" | "trunc") && a.len() == 1 => {
                match self.origin(&a[0], sites, budget)? {
                    Origin::Constant(c) => Some(Origin::Constant(c & super::mask(e.bits))),
                    _ => None,
                }
            }
            _ => None,
        }
    }
    fn sources(&self, e: &Expr, sites: &mut BTreeSet<u64>, budget: &mut usize) {
        if *budget == 0 {
            return;
        }
        *budget -= 1;
        match &e.term {
            Term::Value(v) => {
                if let Some(n) = self.defs.get(v.as_str()) {
                    sites.extend(&n.sources);
                    self.sources(&n.expr, sites, budget);
                }
            }
            Term::Apply(op, a) if op == "load" && a.len() == 2 => {
                self.sources(&a[1], sites, budget);
                if let Some((value, store)) = frame::stored_value(e, &self.defs, &self.offsets) {
                    sites.extend(&store.sources);
                    self.sources(value, sites, budget);
                }
            }
            Term::Apply(_, a) => {
                for part in a {
                    self.sources(part, sites, budget)
                }
            }
            _ => (),
        }
    }
}

pub(crate) fn bind(
    image: &Image,
    probe: &Program,
    interfaces: &mut Interfaces,
    index: Option<&Index>,
    abi: &Abi,
) -> crate::Result<()> {
    let catalog = image.methods()?;
    let trace = Trace::new(&probe.blocks);
    for n in probe.blocks.iter().flat_map(|b| &b.nodes) {
        let Some(m) = &n.message else { continue };
        crate::analysis::checkpoint()?;
        let pc = m.instruction;
        let out = interfaces.messages.get_mut(&pc).unwrap();
        let mut sites = out.sources.iter().copied().collect();
        let origin = trace.origin(&m.receiver, &mut sites, &mut 64);
        let argument = if let Some(Origin::Incoming(r)) = origin {
            out.receiver_origin = Some(incoming(r));
            interfaces
                .declaration
                .as_ref()
                .and_then(|d| d.parameters.iter().find(|a| a.register == r))
        } else {
            None
        };
        out.receiver_class = argument.and_then(|a| index?.objc_class(a.pointer_die?));
        let loaded_class_reference = match origin {
            Some(Origin::Load(addr)) => image.sections.iter().any(|s| {
                matches!(s.name.as_str(), "__objc_classrefs" | "__objc_superrefs")
                    && addr
                        .checked_sub(s.address)
                        .is_some_and(|off| off < s.file_size)
            }),
            _ => false,
        };
        let class_receiver = argument.is_some_and(|a| a.type_name.as_deref() == Some("Class"))
            || loaded_class_reference;
        let slot = out.dispatch.stub_selref.or_else(|| {
            match trace.origin(&m.selector_expression, &mut sites, &mut 64)? {
                Origin::Load(addr) => Some(addr),
                Origin::Incoming(reg) => {
                    out.selector_origin = Some(incoming(reg));
                    None
                }
                _ => None,
            }
        });
        let selector = slot.and_then(|a| catalog.selectors.get(&a));
        if selector.is_some() {
            out.selector_reference = slot;
        }
        out.sources = sites.into_iter().collect();
        if let (Some(named), Some(loaded)) = (&out.selector, selector)
            && named != loaded
        {
            out.selector = None;
            out.prototype_status = PrototypeStatus::ConflictingSelector;
            continue;
        }
        if selector.is_some() {
            out.selector = selector.cloned();
        }
        let Some(sel) = out.selector.as_deref() else {
            out.prototype_status = PrototypeStatus::RuntimeSelector;
            continue;
        };
        if class_receiver {
            out.prototype_status = PrototypeStatus::ClassReceiver;
            continue;
        }
        out.encodings = catalog
            .methods
            .get(sel)
            .into_iter()
            .flatten()
            .filter(|m| {
                out.receiver_class.as_ref().is_none_or(|c| {
                    !m.class_method
                        && m.owner
                            .as_ref()
                            .is_none_or(|other| catalog.related(c, other))
                })
            })
            .cloned()
            .collect();
        if !out.encodings.is_empty() && out.encodings.iter().all(|m| m.class_method) {
            out.prototype_status = PrototypeStatus::ClassMethodOnly;
            continue;
        }
        let result = method_prototype(
            index,
            abi,
            sel,
            out.receiver_class.as_deref(),
            &out.encodings,
            &mut out.declaration_dies,
        );
        match result {
            Ok((proto, status)) => {
                interfaces.sites.insert(pc, proto);
                out.prototype_status = status;
            }
            Err(status) => out.prototype_status = status,
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PrototypeStatus {
    Unknown,
    Declared,
    InferredRuntimeEncoding,
    MissingPrototype,
    UnsupportedDeclaration,
    UnsupportedEncoding,
    ConflictingPrototypes,
    IncompatibleSelector,
    ConflictingSelector,
    RuntimeSelector,
    ClassReceiver,
    ClassMethodOnly,
}

fn method_prototype(
    index: Option<&Index>,
    abi: &Abi,
    sel: &str,
    class: Option<&str>,
    encodings: &[MethodEncoding],
    dies: &mut Vec<usize>,
) -> Result<(Prototype, PrototypeStatus), PrototypeStatus> {
    use PrototypeStatus::*;
    let mut shape = None;
    let mut declared = None;
    if let (Some(index), Some(class)) = (index, class) {
        let ids = index.objc_declarations(class, sel);
        dies.extend_from_slice(ids);
        for &id in ids {
            let (key, proto) = index
                .objc_signature(id, sel, abi)
                .ok_or(UnsupportedDeclaration)?;
            if shape.as_ref().is_some_and(|s| s != &key) {
                return Err(ConflictingPrototypes);
            }
            shape = Some(key);
            declared = Some(proto);
        }
    }
    for m in encodings {
        let key = m
            .encoding
            .as_deref()
            .and_then(encoding)
            .ok_or(UnsupportedEncoding)?;
        if shape.as_ref().is_some_and(|s| s != &key) {
            return Err(ConflictingPrototypes);
        }
        shape = Some(key);
    }
    let shape = shape.ok_or(MissingPrototype)?;
    if sel.bytes().filter(|&c| c == b':').count() != shape.len() - 1 {
        return Err(IncompatibleSelector);
    }
    Ok(match declared {
        Some(proto) => (proto, Declared),
        None => (runtime_proto(sel, &shape), InferredRuntimeEncoding),
    })
}

pub(crate) fn provenance(blocks: &mut [super::IrBlock]) {
    let additions = {
        let trace = Trace::new(blocks);
        blocks
            .iter()
            .flat_map(|b| &b.nodes)
            .filter_map(|n| {
                let m = n.message.as_ref()?;
                let mut sites: BTreeSet<_> = m.sources.iter().copied().collect();
                sites.insert(m.instruction);
                for e in [&m.receiver, &m.selector_expression]
                    .into_iter()
                    .chain(&m.explicit_arguments)
                {
                    trace.sources(e, &mut sites, &mut 128);
                }
                Some((m.instruction, sites.into_iter().collect::<Vec<_>>()))
            })
            .collect::<BTreeMap<_, _>>()
    };
    for m in blocks
        .iter_mut()
        .flat_map(|b| &mut b.nodes)
        .filter_map(|n| n.message.as_mut())
    {
        m.sources = additions[&m.instruction].clone();
    }
}
