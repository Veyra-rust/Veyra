//! Prove a call interface from the runtime pointer and every reaching declaration.
use super::{
    Expr, IrBlock, Node, Program, Term, object_args::address_sites, result_storage::Analysis,
    stack_args::Site,
};
use crate::{
    analysis::Function,
    calls::{
        CallbackArm, CallbackBinding, CallbackMemberLoad, CallbackOrigin, CallbackParameter,
        CallbackSelection, Interfaces, Prototype, SelectionEdges,
    },
    frame::{self, StackSource},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};

type MemberLoads = BTreeMap<String, (CallbackMemberLoad, Rc<CallbackParameter>)>;

struct Flow<'a> {
    analysis: Analysis<'a>,
    blocks: BTreeMap<u64, &'a IrBlock>,
    predecessors: BTreeMap<u64, Vec<u64>>,
    parameters: &'a [CallbackParameter],
    member_loads: MemberLoads,
    external_stores: BTreeSet<&'a str>,
}

struct Trace<'a> {
    flow: &'a Flow<'a>,
    incomplete: bool,
    conflicting: bool,
    first: Option<&'a CallbackParameter>,
    sites: BTreeMap<String, Site>,
    budget: usize,
    active: BTreeSet<String>,
}
impl<'a> Trace<'a> {
    fn record(&mut self, n: &Node) {
        if !n.sources.is_empty() {
            self.sites
                .entry(n.id.clone())
                .or_insert_with(|| Site::from(n));
        }
    }
    fn parameter(&mut self, reg: &str) -> Option<CallbackBinding> {
        let param = self
            .flow
            .parameters
            .iter()
            .find(|p| p.entry_register == reg)?;
        self.accept(param);
        Some(CallbackBinding::Parameter {
            parameter_position: param.position,
            name: param.signature.name.clone(),
            entry_register: param.entry_register.clone(),
            pointer_die: param.pointer_die,
            subroutine_die: param.subroutine_die,
        })
    }

    fn accept(&mut self, param: &'a CallbackParameter) {
        if let Some(first) = self.first
            && first.subroutine_die != param.subroutine_die
            && !(first.types.is_some() && first.types == param.types)
        {
            self.conflicting = true;
        }
        self.first.get_or_insert(param);
    }
    fn alternative(&mut self, expr: &Expr) -> CallbackBinding {
        self.pointer(expr).unwrap_or_else(|| {
            self.incomplete = true;
            CallbackBinding::Unknown {
                unresolved: expr.clone(),
            }
        })
    }
    fn pointer(&mut self, expr: &Expr) -> Option<CallbackBinding> {
        self.budget = self.budget.checked_sub(1)?;
        if expr.bits != 64 {
            return None;
        }
        if let Term::Value(v) = &expr.term {
            if self.active.len() >= 64 || !self.active.insert(v.clone()) {
                return None;
            }
            let result = self.pointer_value(expr);
            self.active.remove(v);
            result
        } else {
            self.pointer_value(expr)
        }
    }

    fn pointer_value(&mut self, expr: &Expr) -> Option<CallbackBinding> {
        match &expr.term {
            Term::Value(v) => {
                if let Some(reg) = v.strip_suffix("_in") {
                    return self.parameter(reg);
                }
                let &(n, block) = self.flow.analysis.defs.get(v.as_str())?;
                if n.dest.as_ref() != Some(v) {
                    return None;
                }
                self.record(n);
                if let Some((member, param)) = self.flow.member_loads.get(&n.id) {
                    self.accept(param);
                    if let Term::Apply(_, args) = &n.expr.term {
                        address_sites(
                            &self.flow.analysis,
                            &args[1],
                            &mut self.sites,
                            &mut self.budget,
                        );
                    }
                    return Some(CallbackBinding::Member {
                        member: Box::new(member.clone()),
                    });
                }
                if let Term::Apply(op, args) = &n.expr.term {
                    if op == "phi" && n.kind == "phi" {
                        if args.len() > self.budget {
                            return None;
                        }
                        let values = args.iter().map(|e| self.alternative(e)).collect();
                        return self.join(n, block, values);
                    }
                    if op == "select"
                        && let [cond, yes, no] = args.as_slice()
                    {
                        if let Term::Constant(value) = cond.term {
                            return self.pointer(if value == 0 { no } else { yes });
                        }
                        let yes = self.alternative(yes);
                        let no = self.alternative(no);
                        return self.selection(n, cond, yes, no, None);
                    }
                }
                (n.kind == "assign").then(|| self.pointer(&n.expr))?
            }
            Term::Apply(op, args) if op == "load" => {
                let a = &self.flow.analysis;
                address_sites(a, &args[1], &mut self.sites, &mut self.budget);
                let source = frame::stack_source(
                    expr,
                    &self.flow.external_stores,
                    &a.stack,
                    &|v| a.defs.get(v).map(|(n, _)| *n),
                    &mut self.budget,
                )?;
                self.stored(source)
            }
            _ => {
                // Keep the existing proof for affine copies that cancel to zero.
                let a = &self.flow.analysis;
                let addr = a.address(expr, &mut self.budget)?;
                if addr.off != 0 {
                    return None;
                }
                address_sites(a, expr, &mut self.sites, &mut self.budget);
                self.parameter(addr.base.strip_suffix("_in")?)
            }
        }
    }
    fn stored(&mut self, source: StackSource<'a>) -> Option<CallbackBinding> {
        match source {
            StackSource::Store(n) => {
                self.record(n);
                let Term::Apply(_, parts) = &n.expr.term else {
                    return None;
                };
                Some(self.alternative(&parts[2]))
            }
            StackSource::Join(n, paths) => {
                let block = self.flow.analysis.defs.get(n.dest.as_deref()?)?.1;
                let values = paths
                    .into_iter()
                    .map(|s| self.stored(s))
                    .collect::<Option<Vec<_>>>()?;
                self.join(n, block, values)
            }
        }
    }

    // Walk only single-entry linear arms. If these paths do not identify one
    // controlling branch, keep the actual predecessor labels in the result.
    fn controller(&mut self, mut pred: u64, mut next: u64) -> Option<(&'a Node, bool)> {
        loop {
            self.budget = self.budget.checked_sub(1)?;
            let block = self.flow.blocks.get(&pred)?;
            if block.edges.len() != 1 {
                let [a, b] = block.edges.as_slice() else {
                    return None;
                };
                if a.target == b.target {
                    return None;
                }
                let edge = [a, b]
                    .into_iter()
                    .find(|e| e.local && e.target == Some(next))?;
                let branch = block.nodes.last().filter(|n| n.kind == "branch")?;
                return match edge.kind.as_str() {
                    "taken" => Some((branch, true)),
                    "fallthrough" => Some((branch, false)),
                    _ => None,
                };
            }
            let [parent] = self.flow.predecessors.get(&pred)?.as_slice() else {
                return None;
            };
            next = pred;
            pred = *parent;
        }
    }

    fn join(
        &mut self,
        n: &Node,
        block: u64,
        values: Vec<CallbackBinding>,
    ) -> Option<CallbackBinding> {
        if values.len() != n.incoming.len() || values.is_empty() {
            return None;
        }
        let mut incoming = n
            .incoming
            .iter()
            .zip(values)
            .map(|(label, value)| {
                let predecessor = u64::from_str_radix(label.strip_prefix("0x")?, 16).ok()?;
                Some(CallbackArm { predecessor, value })
            })
            .collect::<Option<Vec<_>>>()?;
        if let [a, b] = incoming.as_slice()
            && let Some((branch, truth)) = self.controller(a.predecessor, block)
            && let Some((other, opposite)) = self.controller(b.predecessor, block)
            && branch.id == other.id
            && truth != opposite
        {
            if !truth {
                incoming.swap(0, 1);
            }
            let mut arms = incoming.into_iter();
            let yes = arms.next()?;
            let no = arms.next()?;
            let edges = SelectionEdges {
                join: block,
                true_predecessor: yes.predecessor,
                false_predecessor: no.predecessor,
            };
            return self.selection(branch, &branch.expr, yes.value, no.value, Some(edges));
        }
        Some(CallbackBinding::Joined {
            join: block,
            incoming,
        })
    }

    // Inline only pure arithmetic and values from verified private spills.
    // A load from arbitrary memory must refer to its original SSA snapshot.
    fn condition(&mut self, expr: &Expr, depth: usize) -> Expr {
        if depth == 0 || self.budget == 0 {
            return expr.clone();
        }
        self.budget -= 1;
        match &expr.term {
            Term::Value(v) => {
                if let Some(&(n, _)) = self.flow.analysis.defs.get(v.as_str())
                    && n.dest.as_ref() == Some(v)
                    && n.kind == "assign"
                {
                    let mut ok = true;
                    n.expr.walk(&mut |e| {
                        if matches!(&e.term,Term::Apply(op,_) if op == "load") {
                            ok = false
                        }
                    });
                    if ok {
                        self.record(n);
                        return self.condition(&n.expr, depth - 1);
                    }
                    // ARM64 W-register reloads zero-extend their 32-bit input.
                    let low = match &n.expr.term {
                        Term::Apply(op, args) if op == "zext" => &args[0],
                        _ => &n.expr,
                    };
                    if let Term::Apply(op, args) = &low.term
                        && op == "load"
                        && let Some((value, store, 0)) =
                            self.flow
                                .analysis
                                .spill_slice(args, 0, low.bits, &mut self.budget)
                        && value.bits == low.bits
                    {
                        self.record(n);
                        self.record(store);
                        return self.condition(value, depth - 1).cast(expr.bits);
                    }
                }
                expr.clone()
            }
            Term::Apply(op, args) => {
                let parts: Vec<_> = args.iter().map(|x| self.condition(x, depth - 1)).collect();
                if op == "trunc"
                    && let Term::Apply(ext, inner) = &parts[0].term
                    && ext == "zext"
                    && inner[0].bits == expr.bits
                {
                    return inner[0].clone();
                }
                if matches!(op.as_str(), "cc_eq" | "cc_ne")
                    && let Term::Apply(flags, cmp) = &parts[0].term
                    && flags == "flags_sub"
                {
                    return Expr::op(&op[3..], 1, cmp.clone());
                }
                Expr::op(op, expr.bits, parts)
            }
            _ => expr.clone(),
        }
    }
    fn selection(
        &mut self,
        n: &Node,
        cond: &Expr,
        yes: CallbackBinding,
        no: CallbackBinding,
        edges: Option<SelectionEdges>,
    ) -> Option<CallbackBinding> {
        self.record(n);
        Some(CallbackBinding::Selected {
            selection: Box::new(CallbackSelection {
                instruction: *n.sources.first()?,
                condition: self.condition(cond, 24),
                when_true: yes,
                when_false: no,
                edges,
            }),
        })
    }
}

// Only the value produced by the original, full-width load inherits the
// member's type. Reloading the same effective address is a separate observation.
fn member_loads(
    probe: &Program,
    index: &crate::debug_types::Index,
    abi: &super::Abi,
    decl: &Prototype,
) -> MemberLoads {
    use super::object_args::{Carrier, Passing};
    let mut loads = BTreeMap::new();
    let mut objects = probe
        .object_parameters
        .iter()
        .filter(|p| p.fields.iter().any(|f| f.callback.is_some()))
        .peekable();
    if objects.peek().is_none() {
        return loads;
    }
    let nodes: BTreeMap<_, _> = probe
        .blocks
        .iter()
        .flat_map(|b| &b.nodes)
        .filter(|n| {
            n.kind == "assign"
                && n.expr.bits == 64
                && matches!(&n.expr.term,Term::Apply(op,_) if op=="load")
        })
        .map(|n| (n.id.as_str(), n))
        .collect();
    for obj in objects {
        let (Passing::ExplicitPointer, Carrier::Register(reg), Some(position)) =
            (&obj.kind, &obj.carrier, obj.source_position)
        else {
            continue;
        };
        let Some(object_die) = decl
            .parameters
            .iter()
            .find(|p| p.register == *reg && p.source_position == Some(position))
            .and_then(|p| p.pointer_die)
        else {
            continue;
        };
        let volatile_object = index.pointer_layout(object_die).qualifiers.is_volatile;
        let fields: BTreeMap<_, _> = obj
            .fields
            .iter()
            .filter(|f| f.callback.is_some())
            .map(|f| (f.offset, f))
            .collect();
        let mut signatures = BTreeMap::new();
        for access in &obj.accesses {
            if access.kind != "load" || access.size != 8 {
                continue;
            }
            let Some(name) = &access.field else { continue };
            // object_args supplies a name only for a unique full-width match.
            let Ok(offset) = u64::try_from(access.offset) else {
                continue;
            };
            let Some(field) = fields
                .get(&offset)
                .filter(|m| m.name.as_ref() == Some(name) && m.size == access.size)
            else {
                continue;
            };
            let (Some(field_die), Some(ty)) = (&field.callback, &field.pointer_type) else {
                continue;
            };
            let Some(param) = signatures
                .entry(field_die.member_die)
                .or_insert_with(|| {
                    index
                        .member_callback(field_die.pointer_die, position, reg, name.clone(), abi)
                        .map(Rc::new)
                })
                .as_ref()
            else {
                continue;
            };
            let Some(&n) = nodes.get(access.site.ir.as_str()) else {
                continue;
            };
            let Some(ssa) = &n.dest else { continue };
            let Term::Apply(_, args) = &n.expr.term else {
                continue;
            };
            let Term::Value(memory) = &args[0].term else {
                continue;
            };
            loads.insert(
                n.id.clone(),
                (
                    CallbackMemberLoad {
                        object: obj.name.clone().unwrap_or_else(|| format!("arg{position}")),
                        parameter_position: position,
                        entry_register: reg.clone(),
                        object_pointer_die: object_die,
                        field: name.clone(),
                        type_name: if field.qualifiers.is_volatile || field.qualifiers.is_const {
                            // A value snapshot does not inherit the storage qualifiers of its member.
                            index
                                .type_name(field_die.pointer_die, 0)
                                .unwrap_or_else(|| ty.clone())
                        } else {
                            ty.clone()
                        },
                        member_die: field_die.member_die,
                        pointer_die: field_die.pointer_die,
                        subroutine_die: param.subroutine_die,
                        byte_offset: field.offset,
                        bytes: field.size,
                        volatile: field.qualifiers.is_volatile || volatile_object,
                        load: access.site.clone(),
                        loaded_ssa: ssa.clone(),
                        memory_ssa: memory.clone(),
                    },
                    Rc::clone(param),
                ),
            );
        }
    }
    loads
}

// A terminal computed jump can forward the caller's return address when a
// leaf has preserved entry SP, LR and the nonvolatile register banks.
fn frameless_tail(probe: &Program) -> bool {
    let [block] = probe.blocks.as_slice() else {
        return false;
    };
    let [edge] = block.edges.as_slice() else {
        return false;
    };
    if edge.local || edge.target.is_some() || edge.kind != "jump" {
        return false;
    }
    block.nodes.iter().all(|n| {
        if matches!(n.kind.as_str(), "call" | "opaque" | "call_if" | "opaque_if") {
            return false;
        }
        n.dest.iter().chain(&n.outputs).all(|ssa| {
            let r = ssa.split('_').next().unwrap_or("");
            !(r == "sp"
                || r.strip_prefix('x')
                    .and_then(|v| v.parse::<u8>().ok())
                    .is_some_and(|n| (18..=30).contains(&n))
                || r.strip_prefix('v')
                    .and_then(|v| v.parse::<u8>().ok())
                    .is_some_and(|n| (8..=15).contains(&n)))
        })
    })
}

pub(crate) fn bind(
    f: &Function,
    probe: &Program,
    interfaces: &mut Interfaces,
    index: &crate::debug_types::Index,
    abi: &super::Abi,
) {
    let Some(decl) = &interfaces.declaration else {
        return;
    };
    let mut analysis = Analysis::new(f.entry, &probe.blocks);
    analysis.result_pointer_known = decl.result_storage.is_some();
    let tail = frameless_tail(probe);
    let mut flow = Flow {
        member_loads: member_loads(probe, index, abi, decl),
        external_stores: super::object_args::caller_field_stores(&probe.object_parameters),
        analysis,
        blocks: probe.blocks.iter().map(|b| (b.address, b)).collect(),
        predecessors: BTreeMap::new(),
        parameters: &decl.callback_parameters,
    };
    for b in &probe.blocks {
        for target in b.edges.iter().filter(|e| e.local).filter_map(|e| e.target) {
            flow.predecessors.entry(target).or_default().push(b.address);
        }
    }
    let instructions: BTreeMap<_, _> = f
        .blocks
        .iter()
        .flat_map(|b| &b.instructions)
        .map(|i| (i.address, i))
        .collect();
    for n in probe
        .blocks
        .iter()
        .flat_map(|b| &b.nodes)
        .filter(|n| (n.kind == "call" || (tail && n.kind == "jump")) && n.call.is_none())
    {
        let Some(instruction) = n.sources.first().and_then(|pc| instructions.get(pc)) else {
            continue;
        };
        let target = if n.kind == "jump" && super::a64_auth::target(instruction, &f.arch).is_some()
        {
            &n.expr
        } else if let Term::Apply(op, parts) = &n.expr.term
            && op == "indirect_call"
        {
            &parts[0]
        } else {
            continue;
        };
        let pointer = match &target.term {
            Term::Apply(auth, args)
                if matches!(auth.as_str(), "ptrauth_auth_ia" | "ptrauth_auth_ib") =>
            {
                &args[0]
            }
            _ => target,
        };
        let mut trace = Trace {
            flow: &flow,
            first: None,
            incomplete: false,
            conflicting: false,
            sites: BTreeMap::new(),
            budget: 512,
            active: BTreeSet::new(),
        };
        let Some(binding) = trace.pointer(pointer) else {
            continue;
        };
        let Some(param) = trace.first else { continue };
        if n.kind == "jump"
            && (!matches!(binding, CallbackBinding::Member { .. })
                || trace.incomplete
                || trace.conflicting
                || decl.result_storage.is_some()
                || !decl.result_lanes.is_empty()
                || decl.unmapped_return
                || !decl
                    .return_type
                    .as_ref()
                    .zip(param.signature.return_type.as_ref())
                    .is_some_and(|(a, b)| {
                        (a.bits, a.pointer, a.floating_point)
                            == (b.bits, b.pointer, b.floating_point)
                    }))
        {
            continue;
        }
        let pc = instruction.address;
        let mut signature: Prototype = param.signature.clone();
        if matches!(
            binding,
            CallbackBinding::Selected { .. } | CallbackBinding::Joined { .. }
        ) {
            signature.name = "selected_callback".into()
        }
        let origin = CallbackOrigin {
            instruction: pc,
            mnemonic: instruction.mnemonic.clone(),
            binding,
            definitions: trace.sites.into_values().collect(),
        };
        if trace.conflicting || trace.incomplete {
            let reason = if trace.conflicting {
                "conflicting callback declarations"
            } else {
                "incomplete callback evidence"
            };
            interfaces.unresolved_callbacks.insert(
                pc,
                crate::calls::UnresolvedCallback {
                    reason: reason.into(),
                    origin,
                },
            );
        } else {
            interfaces.callback_origins.insert(pc, origin);
            interfaces.sites.insert(pc, signature);
        }
    }
}
