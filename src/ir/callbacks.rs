//! Prove a call interface from the runtime pointer and every reaching declaration.
use super::{
    Expr, IrBlock, Node, Program, Term, object_args::address_sites, result_storage::Analysis,
    stack_args::Site,
};
use crate::{
    analysis::Function,
    calls::{
        CallbackArm, CallbackBinding, CallbackOrigin, CallbackParameter, CallbackSelection,
        Interfaces, Prototype, SelectionEdges,
    },
    frame::{self, StackSource},
};
use std::collections::{BTreeMap, BTreeSet};

struct Flow<'a> {
    analysis: Analysis<'a>,
    blocks: BTreeMap<u64, &'a IrBlock>,
    predecessors: BTreeMap<u64, Vec<u64>>,
    parameters: &'a [CallbackParameter],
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
        if let Some(first) = self.first
            && first.subroutine_die != param.subroutine_die
            && !(first.types.is_some() && first.types == param.types)
        {
            self.conflicting = true;
        }
        self.first.get_or_insert(param);
        Some(CallbackBinding::Parameter {
            parameter_position: param.position,
            name: param.signature.name.clone(),
            entry_register: param.entry_register.clone(),
            pointer_die: param.pointer_die,
            subroutine_die: param.subroutine_die,
        })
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

pub(crate) fn bind(f: &Function, probe: &Program, interfaces: &mut Interfaces) {
    let Some(decl) = &interfaces.declaration else {
        return;
    };
    let mut analysis = Analysis::new(f.entry, &probe.blocks);
    analysis.result_pointer_known = decl.result_storage.is_some();
    let mut flow = Flow {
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
        .filter(|n| n.kind == "call" && n.call.is_none())
    {
        let Term::Apply(op, parts) = &n.expr.term else {
            continue;
        };
        if op != "indirect_call" {
            continue;
        }
        let pointer = match &parts[0].term {
            Term::Apply(auth, args)
                if matches!(auth.as_str(), "ptrauth_auth_ia" | "ptrauth_auth_ib") =>
            {
                &args[0]
            }
            _ => &parts[0],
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
        let Some(instruction) = n.sources.first().and_then(|pc| instructions.get(pc)) else {
            continue;
        };
        let pc = instruction.address;
        let mut signature: Prototype = param.signature.clone();
        if !matches!(binding, CallbackBinding::Parameter { .. }) {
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
