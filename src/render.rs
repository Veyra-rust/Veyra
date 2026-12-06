mod address;
mod float_view;
mod frame_view;
use crate::ir::object_args::{self, Carrier, Observation, Passing};
use crate::ir::stack_args::{OperandUse, Parameter as StackParameter, Transfer as StackTransfer};
use crate::{
    analysis::{Edge, Function},
    ir::{Expr, Node, Program, Term},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Line {
    pub text: String,
    pub instructions: Vec<u64>,
    pub ir: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Pseudocode {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub messages: Vec<crate::ir::objc::Message>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub import_calls: Vec<crate::calls::ImportedCall>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub object_parameters: Vec<object_args::Parameter>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub object_calls: Vec<object_args::Invocation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub object_callers: Vec<object_args::Invocation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stack_parameters: Vec<StackParameter>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stack_calls: Vec<StackTransfer>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stack_callers: Vec<StackTransfer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_storage: Option<crate::ir::result_storage::Storage>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub storage_accesses: Vec<crate::ir::result_storage::Access>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declaration: Option<crate::calls::Prototype>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_evidence: Option<crate::returns::Evidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub omitted_frame: Vec<FrameOmission>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub folded_argument_copies: Vec<ArgumentCopy>,
    pub lines: Vec<Line>,
    pub assembly_to_lines: BTreeMap<u64, Vec<usize>>,
    pub ir_to_lines: BTreeMap<String, Vec<usize>>,
    pub diagnostics: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FrameOmission {
    pub instruction: u64,
    pub ir: String,
    pub reason: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ArgumentCopy {
    pub entry_sp_offset: i64,
    pub bits: u16,
    pub store: u64,
    pub load: u64,
    pub call: u64,
}
pub trait Renderer {
    fn render_macho(
        &self,
        f: &Function,
        mut p: Program,
        name: &str,
        passes: &[Box<dyn crate::ir::Pass + Send + Sync>],
    ) -> Pseudocode {
        for pass in passes {
            pass.run(&mut p);
        }
        self.render(f, &p, name)
    }
    fn render(&self, function: &Function, ir: &Program, name: &str) -> Pseudocode;
}
pub struct CLike;
fn fp_type(bits: u16) -> &'static str {
    if bits == 32 { "float" } else { "double" }
}
fn ty(bits: u16) -> String {
    match bits {
        0 => "state".into(),
        1 => "bool".into(),
        n => format!("u{n}"),
    }
}
fn stack_name(offset: i64, bits: u16) -> String {
    format!(
        "stack_{}{}_{bits}",
        if offset < 0 { "m" } else { "p" },
        offset.unsigned_abs()
    )
}
// A union or unnamed member can have a known ABI offset without a unique designator.
fn member_access(base: &str, field: Option<&str>, offset: Option<u64>, bits: u16) -> String {
    match (field, offset) {
        (Some(field), _) => format!("{base}.{field}"),
        (_, Some(offset)) => format!("fp_at_byte_offset<{bits}>({base}, {offset})"),
        _ => base.to_owned(),
    }
}
fn initializer(field: Option<&str>, offset: Option<u64>, value: &str) -> String {
    if let Some(field) = field {
        format!(".{field} = {value}")
    } else {
        format!("/* byte offset {} */ {value}", offset.unwrap_or_default())
    }
}
fn ident(name: &str) -> String {
    let mut s = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect::<String>();
    if s.is_empty() || s.starts_with(|c: char| c.is_ascii_digit()) {
        s.insert(0, '_')
    }
    s
}
fn safe_text(s: &str) -> String {
    s.escape_default().to_string().replace("*/", "* /")
}
fn target(e: &Edge) -> String {
    if e.kind == "return" {
        return "return unknown_return_value()".into();
    }
    e.target.map_or_else(
        || "unresolved_branch()".into(),
        |a| {
            if e.local {
                format!("goto L_{a:x}")
            } else if e.kind == "tail_call_candidate" {
                format!("transfer_to(0x{a:x}) /* inferred tail call */")
            } else {
                format!("transfer_to(0x{a:x})")
            }
        },
    )
}
fn stack_name_for_argument(slot: &StackParameter) -> Option<String> {
    if slot.unnamed_slot_bytes.is_some() {
        let kind = if slot.floating_point { "f" } else { "u" };
        return Some(format!(
            "unnamed_{kind}{}_at(entry_sp + {})",
            slot.bits, slot.offset
        ));
    }
    let root = slot
        .name
        .as_deref()
        .map(ident)
        .or_else(|| Some(format!("arg{}", slot.source_position?)))?;
    if !slot.floating_point
        && slot.field.is_none()
        && let Some(off) = slot.member_offset
    {
        return Some(format!("bits_at_byte_offset<{}>({root}, {off})", slot.bits));
    }
    Some(member_access(
        &root,
        slot.field.as_deref(),
        slot.member_offset,
        slot.bits,
    ))
}
fn member_spelling(m: &crate::calls::CallbackMemberLoad) -> String {
    format!("{}->{}", ident(&m.object), ident(&m.field))
}
fn saved_callback(m: &crate::calls::CallbackMemberLoad) -> String {
    format!("saved_{}_{}", ident(&m.field), m.load.ir)
}

// A call can absorb its sole nonvolatile target load across pure register
// copies. Every other load keeps a named snapshot at its machine instruction.
fn member_reads<'a>(
    p: &'a Program,
    counts: &BTreeMap<String, usize>,
    inline: &mut BTreeSet<&'a str>,
) -> BTreeMap<&'a str, &'a crate::calls::CallbackMemberLoad> {
    use crate::calls::{CallbackBinding, CallbackMemberLoad};
    fn collect<'a>(b: &'a CallbackBinding, reads: &mut BTreeMap<&'a str, &'a CallbackMemberLoad>) {
        match b {
            CallbackBinding::Member { member } => {
                reads.insert(&member.load.ir, member);
            }
            CallbackBinding::Selected { selection } => {
                collect(&selection.when_true, reads);
                collect(&selection.when_false, reads);
            }
            CallbackBinding::Joined { incoming, .. } => {
                for a in incoming {
                    collect(&a.value, reads);
                }
            }
            _ => {}
        }
    }
    let mut reads = BTreeMap::new();
    for block in &p.blocks {
        let mut pending: Option<&str> = None;
        for n in &block.nodes {
            if let Some(call) = &n.call
                && let Some(t) = &call.indirect_target
            {
                collect(&t.origin.binding, &mut reads);
                if let CallbackBinding::Member { member } = &t.origin.binding
                    && !member.volatile
                    && pending == Some(member.loaded_ssa.as_str())
                    && counts.get(&member.loaded_ssa) == Some(&1)
                    && let Term::Apply(_, args) = &n.expr.term
                {
                    let target = &args[t.operand];
                    let ptr = match &target.term {
                        Term::Apply(auth, parts)
                            if matches!(auth.as_str(), "ptrauth_auth_ia" | "ptrauth_auth_ib") =>
                        {
                            &parts[0]
                        }
                        _ => target,
                    };
                    if matches!(&ptr.term, Term::Value(v) if v == &member.loaded_ssa) {
                        inline.insert(&member.loaded_ssa);
                    }
                }
            } else if let Some(t) = &n.unresolved_callback {
                collect(&t.origin.binding, &mut reads);
            }
            if n.kind == "assign" && matches!(&n.expr.term,Term::Apply(op,_) if op=="load") {
                pending = n.dest.as_deref();
            } else if n.kind != "nop" && (n.kind != "assign" || crate::ir::must_evaluate(&n.expr)) {
                pending = None;
            }
        }
    }
    reads
}

struct Writer<'a> {
    member_reads: BTreeMap<&'a str, &'a crate::calls::CallbackMemberLoad>,
    object_calls: BTreeMap<&'a str, &'a object_args::Invocation>,
    by_value_fields: BTreeMap<&'a str, (&'a object_args::Parameter, &'a object_args::Access)>,
    stack_copy_pointers: BTreeSet<u64>,
    stack_calls: BTreeMap<&'a str, &'a StackTransfer>,
    incoming_loads: BTreeMap<&'a str, &'a StackParameter>,
    stack_uses: BTreeMap<(&'a str, usize), (&'a StackParameter, &'a OperandUse)>,
    storage_accesses: BTreeMap<&'a str, &'a crate::ir::result_storage::Access>,
    aggregate_type: Option<&'a str>,
    exits: BTreeMap<&'a str, &'a crate::returns::Exit>,
    compact_return: bool,
    return_register: &'a str,
    fp_result_bits: Option<u16>,
    addresses: address::Addresses<'a>,
    lines: Vec<Line>,
    defs: BTreeMap<&'a str, &'a Node>,
    inline: BTreeSet<&'a str>,
    names: BTreeMap<u64, String>,
    effects: BTreeMap<String, String>,
    narrow_values: BTreeMap<String, (u16, String)>,
    used_results: BTreeSet<String>,
    slots: BTreeMap<(String, bool), String>,
}
impl<'nodes> Writer<'nodes> {
    fn line(&mut self, indent: usize, text: String, from: &[&Node]) {
        let mut src = BTreeSet::new();
        let mut ids = BTreeSet::new();
        for n in from {
            src.extend(n.sources.iter().copied());
            if let Some(m) = &n.message {
                src.extend(&m.sources);
            }
            ids.insert(n.id.clone());
            ids.extend(n.origins.iter().cloned());
            if let Some(origin) = n
                .call
                .as_ref()
                .and_then(|c| c.indirect_target.as_ref())
                .map(|t| &t.origin)
                .or_else(|| n.unresolved_callback.as_ref().map(|t| &t.origin))
            {
                for site in &origin.definitions {
                    src.insert(site.instruction);
                    ids.insert(site.ir.clone());
                }
            }
            if let Some(call) = self.object_calls.get(n.id.as_str()) {
                for arg in &call.arguments {
                    for site in arg
                        .address_sites
                        .iter()
                        .chain(arg.copies.iter().flat_map(|s| [&s.load, &s.store]))
                    {
                        src.insert(site.instruction);
                        ids.insert(site.ir.clone());
                    }
                }
            }
            if let Some(call) = self.stack_calls.get(n.id.as_str()) {
                for w in call
                    .unconsumed_candidates
                    .iter()
                    .flat_map(|s| &s.reaching.definitions)
                {
                    src.extend(&w.definition_instructions);
                    ids.insert(w.ir.clone());
                }
                for m in &call.members {
                    if let Some(flow) = &m.value_flow {
                        for c in &flow.conversions {
                            src.insert(c.site.instruction);
                            ids.insert(c.site.ir.clone());
                        }
                    }
                    for w in m
                        .reaching
                        .definitions
                        .iter()
                        .chain(m.byte_pieces.iter().flat_map(|p| &p.reaching.definitions))
                    {
                        if w.function == call.caller {
                            src.extend(&w.definition_instructions);
                            ids.insert(w.ir.clone());
                        }
                    }
                }
            }
            if n.kind == "numeric_fp" {
                for idx in 0..2 {
                    if let Some((_, u)) = self.stack_uses.get(&(n.id.as_str(), idx)) {
                        for site in &u.path {
                            src.insert(site.instruction);
                            ids.insert(site.ir.clone());
                        }
                    }
                }
            }
        }
        self.lines.push(Line {
            text: format!("{}{text}", "    ".repeat(indent)),
            instructions: src.into_iter().collect(),
            ir: ids.into_iter().collect(),
        });
    }
    fn authenticated(pointer: String, expr: &Expr, render: impl FnOnce(&Expr) -> String) -> String {
        if let Term::Apply(auth, parts) = &expr.term
            && matches!(auth.as_str(), "ptrauth_auth_ia" | "ptrauth_auth_ib")
        {
            return format!("{auth}({pointer}, {})", render(&parts[1]));
        }
        pointer
    }
    fn callback<'a>(
        &self,
        binding: &crate::calls::CallbackBinding,
        from: &mut Vec<&'a Node>,
    ) -> String
    where
        'nodes: 'a,
    {
        use crate::calls::CallbackBinding;
        match binding {
            CallbackBinding::Unknown { unresolved } => self.expr(unresolved, from),
            CallbackBinding::Member { member } => {
                if self.inline.contains(member.loaded_ssa.as_str()) {
                    member_spelling(member)
                } else {
                    saved_callback(member)
                }
            }
            CallbackBinding::Parameter { name, .. } => ident(name),
            CallbackBinding::Selected { selection: s } => {
                let condition = self.expr(&s.condition, from);
                format!(
                    "({condition} ? {} : {})",
                    self.callback(&s.when_true, from),
                    self.callback(&s.when_false, from)
                )
            }
            CallbackBinding::Joined { incoming, .. } => {
                let arms = incoming
                    .iter()
                    .map(|a| {
                        format!(
                            "block_{:x} => {}",
                            a.predecessor,
                            self.callback(&a.value, from)
                        )
                    })
                    .collect::<Vec<_>>();
                format!("phi({})", arms.join(", "))
            }
        }
    }

    fn expr<'a>(&self, e: &Expr, from: &mut Vec<&'a Node>) -> String
    where
        'nodes: 'a,
    {
        match &e.term {
            Term::Constant(v) => {
                if *v <= 999 {
                    v.to_string()
                } else {
                    format!("{v:#x}")
                }
            }
            Term::Unknown(s) => format!("unknown({:?})", safe_text(s)),
            Term::Register(s) => s.clone(),
            Term::Value(v) => {
                if self.inline.contains(v.as_str())
                    && let Some(&n) = self.defs.get(v.as_str())
                {
                    from.push(n);
                    return self.expr(&n.expr, from);
                }
                self.effects.get(v).cloned().unwrap_or_else(|| v.clone())
            }
            Term::Apply(op, args) => {
                if op == "stack_argument" {
                    let ptr = self.expr(&args[1], from);
                    return format!("read_stack_u{}({ptr})", e.bits);
                }
                if op == "fp_result"
                    && let Term::Value(v) = &args[0].term
                    && self
                        .defs
                        .get(v.as_str())
                        .is_some_and(|n| n.kind == "numeric_fp")
                {
                    return format!("bits_of_f{}({})", e.bits, self.effects.get(v).unwrap_or(v));
                }
                if let Some(cond) = op.strip_prefix("cc_")
                    && let Some(Expr {
                        term: Term::Value(v),
                        ..
                    }) = args.first()
                    && let Some(&n) = self.defs.get(v.as_str())
                    && let Term::Apply(f, ops) = &n.expr.term
                    && f == "flags_sub"
                    && ops.len() == 2
                {
                    let cmp = match cond {
                        "eq" => Some("=="),
                        "ne" => Some("!="),
                        "slt" | "ult" | "arm_lo" => Some("<"),
                        "sle" | "ule" | "arm_ls" => Some("<="),
                        "sgt" | "ugt" | "arm_hi" => Some(">"),
                        "sge" | "uge" | "arm_hs" => Some(">="),
                        _ => None,
                    };
                    if let Some(cmp) = cmp {
                        from.push(n);
                        let mut a = self.expr(&ops[0], from);
                        let mut b = self.expr(&ops[1], from);
                        if cond.starts_with('s') {
                            a = format!("(i{}){a}", ops[0].bits);
                            b = format!("(i{}){b}", ops[1].bits)
                        }
                        return format!("({a} {cmp} {b})");
                    }
                }
                if op == "trunc"
                    && let [input] = args.as_slice()
                {
                    let inner = match &input.term {
                        Term::Value(v) if self.inline.contains(v.as_str()) => {
                            self.defs.get(v.as_str()).map(|&n| (&n.expr, Some(n)))
                        }
                        _ => Some((input, None)),
                    };
                    if let Some((
                        Expr {
                            term: Term::Apply(ext, values),
                            ..
                        },
                        def,
                    )) = inner
                        && ext == "zext"
                        && let [low] = values.as_slice()
                        && low.bits == e.bits
                    {
                        from.extend(def);
                        return self.expr(low, from);
                    }
                }
                if op == "trunc"
                    && let [arg] = args.as_slice()
                    && let Term::Value(v) = &arg.term
                    && let Some((bits, name)) = self.narrow_values.get(v)
                    && *bits == e.bits
                {
                    return name.clone();
                }
                if self.addresses.enabled
                    && op == "trunc"
                    && let [arg] = args.as_slice()
                    && let Term::Value(v) = &arg.term
                    && let Some(name) = self.scalar_reload(v, e.bits, from)
                {
                    return name;
                }
                if self.addresses.enabled && matches!(op.as_str(), "load" | "store") {
                    let write = op == "store";
                    let bits = if write { args[2].bits } else { e.bits };
                    if let Some((parameter, access)) = from
                        .last()
                        .filter(|n| &n.expr == e)
                        .and_then(|n| self.by_value_fields.get(n.id.as_str()))
                        && access.kind == *op
                        && access.size * 8 == u64::from(bits)
                        && let Some(name) = &parameter.name
                    {
                        let stored = write.then(|| self.expr(&args[2], from));
                        return address::object_access(
                            &ident(name),
                            parameter,
                            access,
                            bits,
                            stored.as_deref(),
                        );
                    }
                    if !write
                        && let Some(slot) = from
                            .last()
                            .and_then(|n| self.incoming_loads.get(n.id.as_str()))
                        && bits == slot.bits
                        && (slot.unnamed_slot_bytes.is_some()
                            || self
                                .addresses
                                .stack_offset(&args[1])
                                .and_then(|o| u64::try_from(o).ok())
                                == Some(slot.offset))
                        && let Some(name) = stack_name_for_argument(slot)
                    {
                        return if self.stack_copy_pointers.contains(&slot.offset) {
                            format!("(&{name})")
                        } else if slot.floating_point {
                            format!("bits_of_f{bits}({name})")
                        } else {
                            name
                        };
                    }
                    if let Some(access) = from
                        .last()
                        .and_then(|n| self.storage_accesses.get(n.id.as_str()))
                        && access.kind == *op
                        && access.field.size * 8 == u64::from(bits)
                    {
                        let base = access.call_site.map_or_else(
                            || "result_storage".into(),
                            |pc| format!("result_storage_{pc:x}"),
                        );
                        let lvalue = if let Some(field) = &access.field.name {
                            format!("{base}->{field}")
                        } else {
                            format!("*({} *)((u8 *){base} + {})", ty(bits), access.field.offset)
                        };
                        return if write {
                            format!("{lvalue} = {}", self.expr(&args[2], from))
                        } else {
                            lvalue
                        };
                    }
                    let slot = from
                        .first()
                        .and_then(|n| self.slots.get(&(n.id.clone(), write)))
                        .filter(|name| {
                            self.addresses
                                .stack_offset(&args[1])
                                .is_some_and(|off| **name == stack_name(off, bits))
                        });
                    let value = write.then(|| self.expr(&args[2], from));
                    return match slot {
                        Some(slot) => {
                            value.map_or_else(|| slot.to_owned(), |v| format!("{slot} = {v}"))
                        }
                        None => self.memory_access(&args[1], bits, value.as_deref(), from),
                    };
                }
                if self.addresses.enabled
                    && matches!(op.as_str(), "add" | "sub")
                    && args.len() == 2
                    && self.addresses.is_pointer(&args[1])
                {
                    return format!(
                        "((uintptr_t)({}) {} (uintptr_t)({}))",
                        self.expr(&args[0], from),
                        if op == "add" { '+' } else { '-' },
                        self.expr(&args[1], from)
                    );
                }
                if self.addresses.enabled
                    && matches!(op.as_str(), "add" | "sub")
                    && args.len() == 2
                    && (self.addresses.is_pointer(&args[0])
                        || from.last().is_some_and(|n| {
                            std::ptr::eq(&n.expr, e)
                                && n.dest
                                    .as_deref()
                                    .is_some_and(|d| self.addresses.bases.contains(d))
                        }))
                {
                    return format!(
                        "(uintptr_t)({})",
                        self.byte_sum(op, &args[0], &args[1], "", from)
                    );
                }
                let a = args.iter().map(|x| self.expr(x, from)).collect::<Vec<_>>();
                let bin = match op.as_str() {
                    "add" => "+",
                    "sub" => "-",
                    "mul" => "*",
                    "and" => "&",
                    "or" => "|",
                    "xor" => "^",
                    "eq" => "==",
                    "ne" => "!=",
                    _ => "",
                };
                if !bin.is_empty() && a.len() == 2 {
                    return format!("({} {bin} {})", a[0], a[1]);
                }
                match (op.as_str(), a.as_slice()) {
                    ("when", [cond, executed, _]) if matches!(args[1].term,Term::Apply(ref op, _) if op=="store") =>
                    {
                        format!("if ({cond}) {{ {executed}; }}")
                    }
                    ("when", [cond, executed, skipped]) => {
                        format!("({cond} ? {executed} : {skipped})")
                    }
                    ("sext", [v]) if self.addresses.enabled => {
                        format!("(i{})(i{})({v})", e.bits, args[0].bits)
                    }
                    ("trunc" | "zext", [v]) => format!("({}){v}", ty(e.bits)),
                    ("load", [_, ptr]) => from
                        .first()
                        .and_then(|n| self.slots.get(&(n.id.clone(), false)))
                        .cloned()
                        .unwrap_or_else(|| format!("*({}*)({ptr})", ty(e.bits))),
                    ("store", [_, ptr, v]) => {
                        let dest = from
                            .first()
                            .and_then(|n| self.slots.get(&(n.id.clone(), true)))
                            .cloned()
                            .unwrap_or_else(|| format!("*({}*)({ptr})", ty(args[2].bits)));
                        format!("{dest} = {v}")
                    }
                    _ => format!("{op}({})", a.join(", ")),
                }
            }
        }
    }
    fn emit(&mut self, indent: usize, n: &Node, prefix: &str, suffix: &str) {
        let mut from = vec![n];
        let exp = self.expr(&n.expr, &mut from);
        let text = format!("{prefix}{exp}{suffix}");
        let src = from
            .iter()
            .flat_map(|x| x.sources.iter().copied())
            .collect::<BTreeSet<_>>();
        let ids = from
            .iter()
            .flat_map(|x| {
                x.origins
                    .iter()
                    .cloned()
                    .chain(std::iter::once(x.id.clone()))
            })
            .collect::<BTreeSet<_>>();
        self.lines.push(Line {
            text: format!("{}{text}", "    ".repeat(indent)),
            instructions: src.into_iter().collect(),
            ir: ids.into_iter().collect(),
        });
    }
    fn float_value(&self, value: String, bits: u16) -> String {
        value
            .strip_prefix(&format!("bits_of_f{bits}("))
            .and_then(|v| v.strip_suffix(')'))
            .map_or_else(|| format!("float_from_bits{bits}({value})"), str::to_owned)
    }
    fn return_statement<'a>(&self, n: &'a Node, from: &mut Vec<&'a Node>) -> String
    where
        'nodes: 'a,
    {
        use crate::returns::Origin;
        if matches!(&n.expr.term, Term::Apply(op, _) if op == "void") {
            return "return;".into();
        }
        if let Term::Apply(op, values) = &n.expr.term
            && matches!(op.as_str(), "hfa_return" | "observed_fp_lanes")
            && let Some(exit) = self.exits.get(n.id.as_str())
        {
            let fields = exit
                .members
                .iter()
                .zip(values)
                .map(|(member, expr)| {
                    let v = self.float_value(self.expr(expr, from), member.lane.bits);
                    if member.lane.offset.is_some() {
                        initializer(member.lane.field.as_deref(), member.lane.offset, &v)
                    } else {
                        format!("{} = {v}", member.lane.abi_register)
                    }
                })
                .collect::<Vec<_>>()
                .join(", ");
            return if let Some(ty) = self.aggregate_type {
                format!("return ({ty}){{ {fields} }};")
            } else {
                format!("return_control(); /* {fields}; source grouping and return type unknown */")
            };
        }
        if matches!(&n.expr.term,Term::Apply(op,_) if op=="indirect_result") {
            return "return *result_storage;".into();
        }
        let typed = n.text.as_deref() == Some("DWARF return type");
        let exit = self.exits.get(n.id.as_str()).copied().filter(
            |_| !matches!(&n.expr.term, Term::Apply(op, _) if op == "abi_return_candidates"),
        );
        let value = match exit {
            Some(e)
                if e.origin == Origin::BranchCondition
                    || (typed && e.condition.as_ref().is_some_and(|c| c.bits >= n.expr.bits)) =>
            {
                "0".into()
            }
            Some(e) if e.origin == Origin::UnchangedInput && n.expr.bits == e.value.bits => {
                self.expr(&e.value, from)
            }
            _ => self.expr(&n.expr, from),
        };
        let value = if let Some(bits) = self.fp_result_bits {
            self.float_value(value, bits)
        } else {
            value
        };
        let reg = self.return_register;
        if typed {
            return format!("return {value};");
        }
        let mut statement = match exit.map(|e| e.origin) {
            Some(Origin::IndirectStorage) => "return *result_storage;".into(),
            Some(Origin::UnchangedInput | Origin::Unknown) => {
                format!("return_control(); /* {reg} = {value}; source return type unknown */")
            }
            Some(Origin::BranchCondition) => format!(
                "return {value}; /* branch establishes x0 = {value}; source return type unknown */"
            ),
            Some(Origin::ForwardedCallResult) => format!(
                "return {value}; /* forwarded call result in {reg}; source return type unknown */"
            ),
            Some(Origin::Computed) => {
                format!("return {value}; /* computed {reg}; source return type unknown */")
            }
            None => format!("return {value}; /* inferred return register */"),
        };
        if exit
            .and_then(|e| e.condition.as_ref())
            .is_some_and(|c| c.bits == 32)
        {
            statement.push_str(" /* branch establishes w0 = 0 */");
        }
        statement
    }
    fn body(&mut self, nodes: &[Node], indent: usize) {
        let mut nodes = nodes.iter().peekable();
        while let Some(n) = nodes.next() {
            if n.dest
                .as_ref()
                .is_some_and(|s| self.inline.contains(s.as_str()))
            {
                continue;
            }
            if let Some(m) = self.member_reads.get(n.id.as_str()) {
                let name = crate::debug_types::declarator(&m.type_name, &saved_callback(m));
                self.line(indent, format!("{name} = {};", member_spelling(m)), &[n]);
                continue;
            }
            match n.kind.as_str() {
                "numeric_fp" => {
                    let Term::Apply(op, args) = &n.expr.term else {
                        unreachable!()
                    };
                    let mut from = vec![n];
                    if let Some((from_float, width)) = float_view::conversion(op) {
                        let input = self.expr(&args[0], &mut from);
                        let value = if from_float {
                            self.float_value(input, args[0].bits)
                        } else {
                            format!("(i{})({input})", args[0].bits)
                        };
                        let dest = &self.effects[n.dest.as_ref().unwrap()];
                        let ty = fp_type(width);
                        self.line(indent, format!("{ty} {dest} = ({ty})({value});"), &from);
                        continue;
                    }
                    let operator = float_view::operator(op).unwrap();
                    let mut operand = |idx: usize| {
                        if let Some((slot, u)) = self.stack_uses.get(&(n.id.as_str(), idx))
                            && slot.bits == u.bits
                            && slot.offset == u.stack_offset
                            && slot.floating_point
                            && let Some(name) = stack_name_for_argument(slot)
                        {
                            return name;
                        }
                        let e = &args[idx];
                        self.float_value(self.expr(e, &mut from), e.bits)
                    };
                    let text = format!(
                        "{} {} = {} {operator} {};",
                        fp_type(n.expr.bits),
                        self.effects.get(n.dest.as_ref().unwrap()).unwrap(),
                        operand(0),
                        operand(1)
                    );
                    self.line(indent, text, &from);
                }
                "assign" | "phi" | "fp_eval" | "fp_status" => {
                    let after = if n.kind == "phi" {
                        format!("; /* predecessors {} */", n.incoming.join(", "))
                    } else {
                        ";".into()
                    };
                    self.emit(
                        indent,
                        n,
                        &format!("{} {} = ", ty(n.expr.bits), n.dest.as_deref().unwrap()),
                        &after,
                    )
                }
                "return" => {
                    let mut from = vec![n];
                    let statement = self.return_statement(n, &mut from);
                    self.line(indent, statement, &from);
                }
                "store" | "read" => self.emit(indent, n, "", ";"),
                "opaque_if" | "call_if" => {
                    if let Term::Apply(_, inputs) = &n.expr.term {
                        let mut from = vec![n];
                        let cond = self.expr(&inputs[0], &mut from);
                        let before = self.expr(&inputs[1], &mut from);
                        let action = if n.kind == "call_if" {
                            "call_unknown_signature"
                        } else {
                            "opaque"
                        };
                        let text = safe_text(n.text.as_deref().unwrap_or(""));
                        self.line(
                            indent,
                            format!(
                                "state after_{} = ({cond} ? {action}({text:?}) : {before});",
                                n.id
                            ),
                            &from,
                        );
                    }
                }
                "opaque" => self.line(
                    indent,
                    format!(
                        "state after_{} = opaque({:?});",
                        n.id,
                        n.text.as_deref().unwrap_or("")
                    ),
                    &[n],
                ),
                "call" if n.call.is_some() => {
                    let call = n.call.as_ref().unwrap();
                    let Term::Apply(_, operands) = &n.expr.term else {
                        unreachable!()
                    };
                    let proto = &call.prototype;
                    let mut from = vec![n];
                    let mut args = vec![];
                    let end = call
                        .result_location
                        .as_ref()
                        .map(|l| l.operand)
                        .or_else(|| call.indirect_target.as_ref().map(|t| t.operand))
                        .or_else(|| n.message.as_ref().and_then(|m| m.target_operand))
                        .unwrap_or(operands.len());
                    for (pos, arg) in operands[1..end].iter().enumerate() {
                        let mut value = self.expr(arg, &mut from);
                        arg.walk(&mut |v| {
                            if let Term::Value(ssa) = &v.term
                                && let Some(def) = self.defs.get(ssa.as_str())
                            {
                                from.push(*def)
                            }
                        });
                        if let Some(param) = proto.parameters.iter().find(|p| p.position == pos) {
                            if param.register.starts_with('v') {
                                value = self.float_value(value, param.bits);
                            }
                            if proto.source_order_unknown {
                                value = format!("/* {} */ {value}", param.abi_register);
                            }
                        }
                        if let Some(param) = proto
                            .parameters
                            .iter()
                            .find(|a| a.position == pos && a.offset.is_none())
                            && n.message.is_none()
                            && !proto.formals.is_empty()
                            && let Some(name) = &param.name
                        {
                            value = format!(
                                "/* {} {} */ {value}",
                                safe_text(param.type_name.as_deref().unwrap_or("unknown")),
                                safe_text(name)
                            );
                        }
                        if let Some(m) = self
                            .stack_calls
                            .get(n.id.as_str())
                            .and_then(|t| t.members.iter().find(|m| m.parameter.position == pos))
                        {
                            let slot = &m.parameter;
                            if let [w] = m.reaching.definitions.as_slice()
                                && w.via_calls.is_empty()
                                && !w.value_uncertain
                                && !m.reaching.unknown
                                && !m.reaching.may_be_unwritten
                                && w.offset == slot.offset
                                && w.value.bits >= slot.bits
                            {
                                let mut safe = true;
                                w.value.walk(&mut |e| {
                                    if let Term::Apply(op, _) = &e.term {
                                        safe &= matches!(
                                            op.as_str(),
                                            "trunc"
                                                | "zext"
                                                | "add"
                                                | "sub"
                                                | "shl"
                                                | "and"
                                                | "or"
                                                | "xor"
                                                | "fp_result"
                                                | "sext"
                                        );
                                    }
                                });
                                if safe {
                                    value = self.expr(&w.value.clone().cast(slot.bits), &mut from);
                                }
                            }
                            if slot.floating_point {
                                value = self.float_value(value, slot.bits);
                            }
                            if let Some(flow) = &m.value_flow
                                && flow.promoted_to.as_deref() == Some("int")
                                && let Some(name) = &flow.source_parameter
                            {
                                value = format!("(int){}", ident(name));
                            }
                            if slot.unnamed_slot_bytes.is_some()
                                && matches!(
                                    m.supply,
                                    Some(
                                        crate::ir::stack_args::Supply::OverlapsCallerRead
                                            | crate::ir::stack_args::Supply::Unconfirmed
                                    )
                                )
                            {
                                value = format!("unknown_unnamed_at(call_sp + {})", slot.offset);
                            }
                            if slot.source_position.is_none() {
                                value = format!(
                                    "/* call_sp + {}, {} bits */ {value}",
                                    slot.offset, slot.bits
                                );
                            }
                        }
                        if let Some(binding) = self
                            .object_calls
                            .get(n.id.as_str())
                            .and_then(|c| c.arguments.iter().find(|a| a.operand == pos + 1))
                        {
                            if binding.parameter.kind == Passing::ByValue
                                && let Some(ty) = &binding.parameter.type_name
                            {
                                value = format!("*({} *)({value})", safe_text(ty));
                            }
                            if matches!(
                                binding.observation,
                                Observation::CopiedBytes | Observation::PartialCopy
                            ) {
                                let copied: u64 = binding.copies.iter().map(|s| s.size).sum();
                                value =
                                    format!("/* {copied} copied bytes in caller frame */ {value}");
                            }
                        }
                        args.push(value);
                    }
                    if !proto.formals.is_empty() || proto.variadic {
                        let mut unnamed = Vec::new();
                        if let Some(transfer) = self.stack_calls.get(n.id.as_str()) {
                            let last_prepared = transfer.members.iter().rposition(|m|
                                m.parameter.unnamed_slot_bytes.is_some() && matches!(m.supply,
                                    Some(crate::ir::stack_args::Supply::ObservedStore | crate::ir::stack_args::Supply::PartialOrPathDependent)));
                            if let Some(last) = last_prepared {
                                for m in transfer.members[..=last]
                                    .iter()
                                    .filter(|m| m.parameter.unnamed_slot_bytes.is_some())
                                {
                                    if let Some(value) = args.get(m.parameter.position) {
                                        unnamed.push(value.clone());
                                    }
                                }
                            }
                        }
                        args = proto
                            .formals
                            .iter()
                            .map(|f| {
                                if f.operand_count == 0 {
                                    return format!(
                                        "unknown_argument(/* {} {} */)",
                                        safe_text(f.name.as_deref().unwrap_or("?")),
                                        f.mapping
                                    );
                                }
                                let first = f.first_operand;
                                let fields = proto
                                    .parameters
                                    .iter()
                                    .filter(|p| {
                                        p.position >= first && p.position < first + f.operand_count
                                    })
                                    .filter(|p| p.offset.is_some())
                                    .map(|p| {
                                        initializer(p.field.as_deref(), p.offset, &args[p.position])
                                    })
                                    .chain(
                                        proto
                                            .stack_parameters
                                            .iter()
                                            .filter(|s| {
                                                s.source_position == Some(f.position)
                                                    && s.member_offset.is_some()
                                            })
                                            .map(|s| {
                                                initializer(
                                                    s.field.as_deref(),
                                                    s.member_offset,
                                                    &args[s.position],
                                                )
                                            }),
                                    )
                                    .collect::<Vec<_>>();
                                if fields.is_empty() {
                                    args[first].clone()
                                } else {
                                    format!(
                                        "({}){{ {} }}",
                                        f.type_name.as_deref().unwrap_or("unknown"),
                                        fields.join(", ")
                                    )
                                }
                            })
                            .collect();
                        args.extend(unnamed);
                    }
                    let storage_name = call.result_location.as_ref().map(|loc| {
                        let addr = self.expr(&operands[loc.operand], &mut from);
                        let name = format!("result_storage_{:x}", loc.instruction);
                        let ty = proto.return_type.as_ref().map_or("u8", |t| t.name.as_str());
                        self.line(
                            indent,
                            format!("{ty} *{name} = ({ty} *)({addr}); /* destination in x8 */"),
                            &from,
                        );
                        name
                    });
                    let result = if let Some(storage) = &storage_name
                        && proto
                            .result_storage
                            .as_ref()
                            .is_some_and(|s| s.byte_size.is_some())
                    {
                        format!("*{storage} = ")
                    } else if call
                        .result_members
                        .iter()
                        .any(|m| self.used_results.contains(&m.ssa))
                    {
                        format!(
                            "{} result_{} = ",
                            proto
                                .return_type
                                .as_ref()
                                .map_or("observed_registers", |t| t.name.as_str()),
                            n.id
                        )
                    } else if call
                        .result_ssa
                        .as_ref()
                        .is_some_and(|v| self.used_results.contains(v))
                    {
                        format!(
                            "{} result_{} = ",
                            proto.return_type.as_ref().map_or_else(
                                || proto.fp_result_bits().map_or("u64", fp_type),
                                |t| t.name.as_str()
                            ),
                            n.id
                        )
                    } else {
                        String::new()
                    };
                    let evidence = if n.message.as_ref().is_some_and(|m| {
                        m.prototype_status
                            == crate::ir::objc::PrototypeStatus::InferredRuntimeEncoding
                    }) {
                        " /* inferred from Objective-C method encoding */"
                    } else if call.tail_transfer {
                        " /* tail transfer */"
                    } else if proto.source_order_unknown && !proto.stack_parameters.is_empty() {
                        " /* observed register and stack inputs, source grouping unknown */"
                    } else if proto.source_order_unknown {
                        " /* register arguments, source order unknown */"
                    } else if proto.complete {
                        ""
                    } else if !proto.formals.is_empty() {
                        " /* partial ABI mapping */"
                    } else {
                        " /* inferred arguments */"
                    };
                    let mut forwarded = String::new();
                    if let Some(c) = self.stack_calls.get(n.id.as_str()) {
                        for m in &c.members {
                            if m.parameter.unnamed_slot_bytes.is_some()
                                && matches!(
                                    m.supply,
                                    Some(
                                        crate::ir::stack_args::Supply::Unconfirmed
                                            | crate::ir::stack_args::Supply::OverlapsCallerRead
                                    )
                                )
                            {
                                forwarded.push_str(&format!(" /* callee read at call_sp + {}, argument supply unconfirmed */",m.parameter.offset));
                            }
                        }
                        for s in &c.unconsumed_candidates {
                            forwarded.push_str(&format!(
                                " /* {} bytes stored at call_sp + {}, no observed callee read */",
                                s.stored_bytes, s.offset
                            ));
                        }
                    }
                    if let Some(invocation) = self.object_calls.get(n.id.as_str()) {
                        for binding in &invocation.arguments {
                            if binding.observation == Observation::ForwardedAddress
                                && binding.parameter.kind == Passing::ObservedAddress
                                && let Some(object) = &binding.object
                            {
                                forwarded
                                    .push_str(&format!(" /* forwards {} */", ident(&object.base)));
                            }
                        }
                    }
                    let callee = call.indirect_target.as_ref().map_or_else(
                        || ident(&proto.name),
                        |t| {
                            let pointer = self.callback(&t.origin.binding, &mut from);
                            Self::authenticated(pointer, &operands[t.operand], |e| {
                                self.expr(e, &mut from)
                            })
                        },
                    );
                    let invocation = if let Some(m) = &n.message
                        && let Some(selector) = &m.selector
                    {
                        let labels = selector.trim_end_matches(':').split(':');
                        let body = if args.len() == 2 {
                            safe_text(selector)
                        } else {
                            labels
                                .zip(&args[2..])
                                .map(|(l, v)| format!("{}:{v}", safe_text(l)))
                                .collect::<Vec<_>>()
                                .join(" ")
                        };
                        let receiver = m
                            .receiver_origin
                            .as_ref()
                            .map(|e| self.expr(e, &mut from))
                            .unwrap_or_else(|| args[0].clone());
                        format!("[{receiver} {body}]")
                    } else {
                        format!("{callee}({})", args.join(", "))
                    };
                    self.line(
                        indent,
                        format!("{result}{invocation};{evidence}{forwarded}")
                            + &storage_name
                                .as_ref()
                                .filter(|_| proto.return_type.is_none())
                                .map_or_else(String::new, |s| format!(" /* x8 = {s} */")),
                        &from,
                    );
                }
                "call" => {
                    if let Some(m) = &n.message {
                        let mut from = vec![n];
                        let receiver =
                            self.expr(m.receiver_origin.as_ref().unwrap_or(&m.receiver), &mut from);
                        let sel = m.selector.as_ref().map_or_else(
                            || {
                                self.expr(
                                    m.selector_origin.as_ref().unwrap_or(&m.selector_expression),
                                    &mut from,
                                )
                            },
                            |s| format!("@selector({})", safe_text(s)),
                        );
                        self.line(indent,format!("state after_{} = objc_msgSend_unknown_signature({receiver}, {sel});",n.id),&from);
                        continue;
                    }
                    if let Term::Apply(op, operands) = &n.expr.term
                        && op == "indirect_call"
                    {
                        let mut from = vec![n];
                        let target = if let Some(t) = &n.unresolved_callback {
                            let pointer = self.callback(&t.origin.binding, &mut from);
                            Self::authenticated(pointer, &operands[0], |e| self.expr(e, &mut from))
                        } else {
                            self.expr(&operands[0], &mut from)
                        };
                        self.line(
                            indent,
                            format!("state after_{} = call_unknown_signature({target});", n.id),
                            &from,
                        );
                        continue;
                    }
                    let t = n.text.as_deref().unwrap_or("");
                    let name = t
                        .strip_prefix("sub_")
                        .and_then(|s| u64::from_str_radix(s, 16).ok())
                        .and_then(|a| self.names.get(&a))
                        .map_or(t, String::as_str);
                    self.line(
                        indent,
                        format!(
                            "state after_{} = call_unknown_signature({:?});",
                            n.id,
                            safe_text(name)
                        ),
                        &[n],
                    )
                }
                "guard" if matches!(&n.expr.term,Term::Apply(op,_) if op.starts_with("ptrauth_auth_")) =>
                {
                    let mut from = vec![n];
                    let auth = self.expr(&n.expr, &mut from);
                    let mnemonic = n.text.as_deref().unwrap_or("ret");
                    if self.compact_return && nodes.peek().is_some_and(|ret| ret.kind == "return") {
                        let ret = nodes.next().unwrap();
                        from.push(ret);
                        let statement = self.return_statement(ret, &mut from);
                        self.line(
                            indent,
                            format!("{statement} /* {mnemonic} requires {auth} */"),
                            &from,
                        );
                    } else {
                        self.line(
                            indent,
                            format!("require_authentication({mnemonic:?}, {auth});"),
                            &from,
                        );
                    }
                }
                "guard" => self.line(
                    indent,
                    format!(
                        "require_authentication({:?});",
                        n.text.as_deref().unwrap_or("")
                    ),
                    &[n],
                ),
                "stop" => self.line(
                    indent,
                    format!("stop({:?});", n.text.as_deref().unwrap_or("")),
                    &[n],
                ),
                _ => {}
            }
        }
    }
}
struct Case<'a> {
    block: usize,
    test: &'a Node,
    flags: Option<&'a Node>,
    selector: &'a Expr,
    value: u64,
    hit: &'a Edge,
    miss: &'a Edge,
}
fn equality_case<'a>(
    p: &'a Program,
    i: usize,
    counts: &BTreeMap<String, usize>,
) -> Option<Case<'a>> {
    let b = &p.blocks[i];
    let nodes = &p.blocks[i].nodes;
    if b.edges.len() != 2 {
        return None;
    }
    let test = nodes.last()?;
    if test.kind != "branch" {
        return None;
    }
    let Term::Apply(cc, operands) = &test.expr.term else {
        return None;
    };
    let (selector, value, flags, eq) = match cc.as_str() {
        "eq" | "ne" if nodes.len() == 1 && operands.len() == 2 => {
            (&operands[0], &operands[1], None, cc == "eq")
        }
        "cc_eq" | "cc_ne" if nodes.len() == 2 && operands.len() == 1 => {
            let Term::Value(v) = &operands[0].term else {
                return None;
            };
            let flag = &nodes[0];
            if flag.dest.as_ref() != Some(v) || counts.get(v) != Some(&1) {
                return None;
            }
            let Term::Apply(op, cmp) = &flag.expr.term else {
                return None;
            };
            if op != "flags_sub" || cmp.len() != 2 {
                return None;
            }
            (&cmp[0], &cmp[1], Some(flag), cc == "cc_eq")
        }
        _ => return None,
    };
    let Term::Constant(value) = value.term else {
        return None;
    };
    let hit = usize::from(!eq);
    Some(Case {
        block: i,
        test,
        flags,
        selector,
        value,
        hit: &b.edges[hit],
        miss: &b.edges[1 - hit],
    })
}
fn cases<'a>(
    p: &'a Program,
    i: usize,
    counts: &BTreeMap<String, usize>,
    idx: &BTreeMap<u64, usize>,
    pred: &BTreeMap<u64, usize>,
) -> Vec<Case<'a>> {
    let mut chain: Vec<Case<'a>> = vec![];
    let mut at = i;
    let mut used = BTreeSet::new();
    while let Some(c) = equality_case(p, at, counts) {
        if chain
            .first()
            .is_some_and(|first| first.selector != c.selector)
            || !used.insert(c.value)
        {
            break;
        }
        let next = c
            .miss
            .target
            .filter(|a| c.miss.local && pred.get(a) == Some(&1))
            .and_then(|a| idx.get(&a).copied())
            .filter(|&n| n > at);
        chain.push(c);
        if let Some(n) = next { at = n } else { break }
    }
    if chain.len() < 2 {
        return vec![];
    }
    let hidden = chain[1..]
        .iter()
        .map(|c| p.blocks[c.block].address)
        .collect::<BTreeSet<_>>();
    if chain
        .iter()
        .any(|c| c.hit.target.is_some_and(|a| hidden.contains(&a)))
        || chain
            .last()
            .and_then(|c| c.miss.target)
            .is_some_and(|a| hidden.contains(&a))
    {
        return vec![];
    }
    chain
}

impl Renderer for CLike {
    fn render(&self, f: &Function, p: &Program, name: &str) -> Pseudocode {
        self.emit_function(f, p, name, false)
    }
    fn render_macho(
        &self,
        f: &Function,
        mut p: Program,
        name: &str,
        passes: &[Box<dyn crate::ir::Pass + Send + Sync>],
    ) -> Pseudocode {
        let (candidates, copies) = frame_view::project(f, &mut p);
        float_view::project(&mut p);
        for pass in passes {
            pass.run(&mut p);
        }
        let mut result = self.emit_function(f, &p, name, true);
        for copy in &copies {
            if let Some(lines) = result.assembly_to_lines.get(&copy.call) {
                for &line in lines {
                    let line = &mut result.lines[line - 1];
                    line.text.push_str(&format!(
                        " /* {}-bit write/read at entry_sp{:+} */",
                        copy.bits, copy.entry_sp_offset
                    ));
                }
            }
        }
        result.folded_argument_copies = copies;
        for row in candidates {
            if result
                .ir_to_lines
                .entry(row.ir.clone())
                .or_default()
                .is_empty()
            {
                result.omitted_frame.push(row);
            }
        }
        result
    }
}
impl CLike {
    fn emit_function(&self, f: &Function, p: &Program, name: &str, early: bool) -> Pseudocode {
        let mut counts = BTreeMap::new();
        let mut defs = BTreeMap::new();
        let mut names = BTreeMap::new();
        for r in &f.references {
            if let (Some(a), Some(n)) = (r.to, &r.symbol) {
                names.insert(a, n.clone());
            }
        }
        for n in p.blocks.iter().flat_map(|b| &b.nodes) {
            if let Some(d) = &n.dest {
                defs.insert(d.as_str(), n);
            }
            n.expr.walk(&mut |e| {
                if let Term::Value(v) = &e.term {
                    *counts.entry(v.clone()).or_insert(0usize) += 1
                }
            })
        }
        // Only inline into a consumer in the same block. Loads and potentially faulting authentication retain their evaluation point.
        let mut inline = BTreeSet::new();
        for b in &p.blocks {
            let mut candidates = BTreeSet::new();
            for n in &b.nodes {
                n.expr.walk(&mut |e| {
                    if let Term::Value(v) = &e.term
                        && let Some(&key) = candidates.get(v.as_str())
                    {
                        inline.insert(key);
                    }
                });
                if let Some(d) = &n.dest
                    && n.kind == "assign"
                    && counts.get(d) == Some(&1)
                    && !crate::ir::must_evaluate(&n.expr)
                {
                    candidates.insert(d.as_str());
                }
            }
        }
        // Keep definitions for chains beyond the expression expansion depth.
        let mut depths = BTreeMap::new();
        for b in &p.blocks {
            for n in &b.nodes {
                let mut depth = 0;
                n.expr.walk(&mut |e| {
                    if let Term::Value(v) = &e.term
                        && inline.contains(v.as_str())
                    {
                        depth = depth.max(depths.get(v.as_str()).copied().unwrap_or(0) + 1)
                    }
                });
                if let Some(d) = &n.dest {
                    if depth >= 3 {
                        inline.remove(d.as_str());
                        depth = 0
                    }
                    depths.insert(d.as_str(), depth);
                }
            }
        }
        let mut effects = BTreeMap::new();
        let mut narrow_values = BTreeMap::new();
        let mut used_results = BTreeSet::new();
        for n in p.blocks.iter().flat_map(|b| &b.nodes) {
            if n.kind == "numeric_fp"
                && let Some(dest) = &n.dest
            {
                effects.insert(dest.clone(), format!("fp_value_{}", n.id));
            }
            for dest in &n.outputs {
                if let Some(reg) = dest.strip_suffix(&format!("_{}", n.id)) {
                    let value = if let Some(call) = &n.call {
                        if let Some(member) = call.result_members.iter().find(|m| &m.ssa == dest) {
                            if counts.contains_key(dest) {
                                used_results.insert(dest.clone());
                            }
                            let l = &member.lane;
                            let base = format!("result_{}", n.id);
                            let value = if l.offset.is_some() {
                                member_access(&base, l.field.as_deref(), l.offset, l.bits)
                            } else {
                                format!("{base}.{}", l.abi_register)
                            };
                            narrow_values.insert(
                                dest.clone(),
                                (l.bits, format!("bits_of_f{}({value})", l.bits)),
                            );
                            format!("abi_{reg}_from_low{}({value})", l.bits)
                        } else if call.result_ssa.as_ref() == Some(dest) {
                            if counts.contains_key(dest) {
                                used_results.insert(dest.clone());
                            }
                            let name = format!("result_{}", n.id);
                            if let Some(bits) = call.prototype.fp_result_bits() {
                                narrow_values.insert(
                                    dest.clone(),
                                    (bits, format!("bits_of_f{bits}({name})")),
                                );
                                format!("abi_v0_from_low{bits}({name})")
                            } else if let Some(ty) = &call.prototype.return_type
                                && ty.bits < 64
                            {
                                narrow_values.insert(dest.clone(), (ty.bits, name.clone()));
                                format!("abi_x0_from_low{}({name})", ty.bits)
                            } else {
                                name
                            }
                        } else {
                            format!("clobbered_{}_{reg}", n.id)
                        }
                    } else {
                        format!("after_{}.{reg}", n.id)
                    };
                    effects.insert(dest.clone(), value);
                }
            }
        }
        // Give an entry-relative stack location a local name only for unambiguous references.
        let mut by_pc: BTreeMap<(u64, bool), Vec<_>> = BTreeMap::new();
        for slot in &p.frame.slots {
            for (write, pcs) in [(false, &slot.reads), (true, &slot.writes)] {
                for pc in pcs {
                    by_pc.entry((*pc, write)).or_default().push(slot);
                }
            }
        }
        let mut slots = BTreeMap::new();
        let mut declarations = BTreeMap::new();
        for n in p.blocks.iter().flat_map(|b| &b.nodes) {
            for write in [false, true] {
                let mut width = None;
                n.expr.walk(&mut |e| {
                    if let Term::Apply(op, args) = &e.term {
                        if !write && op == "load" {
                            width = Some(e.bits)
                        } else if write && op == "store" {
                            width = Some(args[2].bits)
                        }
                    }
                });
                if let Some(w) = width
                    && let Some(pc) = n
                        .sources
                        .iter()
                        .find(|pc| by_pc.contains_key(&(**pc, write)))
                    && let Some([slot]) = by_pc.get(&(*pc, write)).map(Vec::as_slice)
                    && w == slot.bits
                {
                    let name = stack_name(slot.offset, w);
                    slots.insert((n.id.clone(), write), name.clone());
                    declarations.insert(name, (w, slot.offset));
                }
            }
        }
        let (result_ty, args, source) = if let Some(d) = &p.declaration {
            let mut args = vec![];
            for p in &d.parameters {
                let name =
                    p.name.as_deref().map(ident).unwrap_or_else(|| {
                        format!("arg{}", p.source_position.unwrap_or(p.position))
                    });
                let name = member_access(&name, p.field.as_deref(), p.offset, p.bits);
                let ssa = format!("{}_in", p.register);
                if p.register.starts_with('v') {
                    narrow_values.insert(
                        ssa.clone(),
                        (p.bits, format!("bits_of_f{}({name})", p.bits)),
                    );
                    effects.insert(
                        ssa,
                        format!("abi_{}_from_low{}({name})", p.register, p.bits),
                    );
                } else if p.bits < 64 {
                    narrow_values.insert(ssa.clone(), (p.bits, name.clone()));
                    effects.insert(
                        ssa,
                        format!("abi_{}_from_low{}({name})", p.register, p.bits),
                    );
                } else {
                    effects.insert(ssa, name.clone());
                }
            }
            for f in &d.formals {
                let name = f
                    .name
                    .as_deref()
                    .map(ident)
                    .unwrap_or_else(|| format!("arg{}", f.position));
                let note = if f.mapping == "register" {
                    String::new()
                } else {
                    format!(" /* {} ABI mapping */", f.mapping)
                };
                let ty = f.type_name.as_deref().unwrap_or("unknown");
                let formal = crate::debug_types::declarator(ty, &name);
                args.push(format!("{formal}{note}"));
            }
            if d.variadic {
                args.push("...".into());
            }
            (
                d.return_type
                    .as_ref()
                    .map_or("unknown", |t| t.name.as_str()),
                args.join(", "),
                d.provenance.as_str(),
            )
        } else {
            let mut args = vec![];
            for arg in &p.signature.parameters {
                if f.arch.starts_with("arm64")
                    && let Some(slot) = arg
                        .register
                        .strip_prefix('x')
                        .and_then(|s| s.parse::<usize>().ok())
                    && slot < 8
                {
                    while args.len() < slot {
                        args.push(format!("unknown arg{}", args.len()));
                    }
                }
                if arg.register.starts_with('v') {
                    let bits = arg.observed_bits;
                    let name = format!("{}_in", crate::calls::view(&arg.register, bits));
                    narrow_values.insert(
                        format!("{}_in", arg.register),
                        (bits, format!("bits_of_f{bits}({name})")),
                    );
                    args.push(format!("{} {name}", fp_type(bits)));
                    continue;
                }
                let ty = if arg.address_operand {
                    "ptr".into()
                } else {
                    ty(arg.observed_bits)
                };
                args.push(format!("{ty} {}_in", arg.register));
            }
            (
                "unknown",
                args.join(", "),
                if p.signature.source_order_unknown {
                    "inferred register inputs, source order unknown"
                } else {
                    p.convention.as_str()
                },
            )
        };
        if p.result_storage.is_some() {
            effects.insert("x8_in".into(), "result_storage".into());
        }
        let by_value = || {
            p.object_parameters
                .iter()
                .filter(|a| a.kind == Passing::ByValue)
        };
        for arg in by_value() {
            if let (Carrier::Register(_), Some(name)) = (&arg.carrier, &arg.name) {
                effects.insert(arg.carrier.root(), format!("(&{})", ident(name)));
            }
        }
        let member_reads = member_reads(p, &counts, &mut inline);
        for m in member_reads.values() {
            effects.insert(m.loaded_ssa.clone(), saved_callback(m));
        }
        let mut w = Writer {
            member_reads,
            object_calls: p
                .object_calls
                .iter()
                .map(|c| (c.site.ir.as_str(), c))
                .collect(),
            by_value_fields: by_value()
                .flat_map(|p| p.accesses.iter().map(move |a| (a.site.ir.as_str(), (p, a))))
                .collect(),
            stack_copy_pointers: by_value()
                .filter_map(|a| match a.carrier {
                    Carrier::Stack(off) => Some(off),
                    _ => None,
                })
                .collect(),
            stack_calls: p.stack_calls.iter().map(|c| (c.ir.as_str(), c)).collect(),
            incoming_loads: p
                .stack_parameters
                .iter()
                .flat_map(|s| {
                    s.reads
                        .iter()
                        .filter(move |r| r.bits == s.bits && r.offset == s.offset)
                        .map(move |r| (r.ir.as_str(), s))
                })
                .collect(),
            stack_uses: p
                .stack_parameters
                .iter()
                .flat_map(|s| {
                    s.reads.iter().flat_map(move |r| {
                        r.uses
                            .iter()
                            .map(move |u| ((u.ir.as_str(), u.operand), (s, u)))
                    })
                })
                .collect(),
            storage_accesses: p
                .storage_accesses
                .iter()
                .map(|a| (a.ir.as_str(), a))
                .collect(),
            aggregate_type: p
                .declaration
                .as_ref()
                .and_then(|d| d.return_type.as_ref())
                .map(|t| t.name.as_str()),
            return_register: p.return_evidence.as_ref().map_or("x0", |r| &r.register),
            fp_result_bits: p.signature.fp_result_bits,
            exits: p
                .return_evidence
                .iter()
                .flat_map(|r| &r.exits)
                .map(|e| (e.ir.as_str(), e))
                .collect(),
            addresses: address::Addresses::new(p),
            compact_return: early && p.blocks.len() == 1,
            lines: vec![],
            defs,
            inline,
            names,
            effects,
            slots,
            narrow_values,
            used_results,
        };
        let return_note = if p
            .return_evidence
            .as_ref()
            .is_some_and(|r| r.declared_type.is_none())
        {
            ", source return type unknown"
        } else {
            ""
        };
        let widths = p
            .return_evidence
            .iter()
            .flat_map(|e| &e.caller_uses)
            .map(|u| u.observed_bits)
            .collect::<BTreeSet<_>>();
        let lane_note = if p.signature.fp_result_bits.is_some() {
            format!(
                ", {} in {}",
                if p.declaration.is_some() {
                    "result"
                } else {
                    "result candidate"
                },
                w.return_register
            )
        } else {
            String::new()
        };
        let caller_note = if widths.is_empty() {
            String::new()
        } else {
            let widths = widths
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join("/");
            format!(", {widths}-bit caller use of {}", w.return_register)
        };
        w.line(
            0,
            format!(
                "{result_ty} {}({args}) {{ /* {source}{return_note}{lane_note}{caller_note} */",
                ident(name)
            ),
            &[],
        );
        if let Some(storage) = &p.result_storage {
            let ty = p
                .declaration
                .as_ref()
                .and_then(|d| d.return_type.as_ref())
                .map_or("u8", |t| t.name.as_str());
            let note = if storage.byte_size.is_some() {
                "caller-provided result"
            } else {
                "observed writes, source grouping unknown"
            };
            w.line(
                1,
                format!("{ty} *result_storage = ({ty} *)x8_in; /* {note} */"),
                &[],
            );
        }
        for (name, (bits, off)) in declarations {
            w.line(
                1,
                format!(
                    "{} &{name} = stack_ref<{}>(entry_sp, {off});",
                    ty(bits),
                    ty(bits)
                ),
                &[],
            );
        }
        let idx: BTreeMap<_, _> = f
            .blocks
            .iter()
            .enumerate()
            .map(|(i, b)| (b.address, i))
            .collect();
        let mut pred = BTreeMap::<u64, usize>::new();
        for e in p.blocks.iter().flat_map(|b| &b.edges).filter(|e| e.local) {
            *pred.entry(e.target.unwrap()).or_default() += 1
        }
        let irreducible = f
            .graph
            .irreducible_regions
            .iter()
            .flat_map(|region| region.members.iter().copied())
            .collect::<BTreeSet<_>>();
        let mut consumed = BTreeSet::new();
        let mut fallthrough = BTreeSet::new();
        for (i, b) in p.blocks.iter().enumerate() {
            if consumed.contains(&i) {
                continue;
            }
            let nodes = &p.blocks[i].nodes;
            if f.blocks.len() > 1
                && !fallthrough.contains(&i)
                && !(early && b.address == f.entry && !pred.contains_key(&b.address))
            {
                w.line(0, format!("L_{:x}:", b.address), &[])
            }
            let chain = cases(p, i, &counts, &idx, &pred);
            if let Some(first) = chain.first()
                && chain
                    .iter()
                    .all(|case| !irreducible.contains(&p.blocks[case.block].address))
            {
                let mut trace = vec![];
                let selector = w.expr(first.selector, &mut trace);
                w.line(1, format!("switch ({selector}) {{"), &[first.test]);
                for c in &chain {
                    let mut from = vec![c.test];
                    from.extend(c.flags);
                    w.line(2, format!("case {}: {};", c.value, target(c.hit)), &from);
                    if c.block != i {
                        consumed.insert(c.block);
                    }
                }
                let last = chain.last().unwrap();
                w.line(2, format!("default: {};", target(last.miss)), &[last.test]);
                w.line(1, "}".into(), &[]);
                continue;
            }
            let control = nodes.iter().find(|n| n.kind == "branch");
            let edges = &b.edges;
            if let Some(table) = &f.blocks[i].jump_table
                && !table.guard_bypassed
            {
                w.body(nodes, 1);
                let origin = nodes
                    .iter()
                    .filter(|n| n.kind == "jump")
                    .collect::<Vec<_>>();
                w.line(
                    1,
                    format!(
                        "switch (register_at({:#x}, \"{}\")) {{ /* inferred jump table */",
                        table.selector_address, table.selector
                    ),
                    &origin,
                );
                let destinations: BTreeMap<_, _> =
                    edges.iter().filter_map(|e| Some((e.target?, e))).collect();
                for (case, address) in table.targets.iter().enumerate() {
                    if let Some(edge) = destinations.get(address) {
                        w.line(2, format!("case {case}: {};", target(edge)), &origin);
                    }
                }
                w.line(2, "default: unresolved_branch();".into(), &origin);
                w.line(1, "}".into(), &origin);
                continue;
            }
            if let Some(n) = control
                && edges.len() == 2
                && !irreducible.contains(&b.address)
            {
                if let Some(back) = edges
                    .iter()
                    .position(|e| e.local && e.target == Some(b.address))
                {
                    w.line(1, "do {".into(), &[n]);
                    w.body(nodes, 2);
                    w.emit(
                        1,
                        n,
                        if back == 0 {
                            "} while ("
                        } else {
                            "} while (!("
                        },
                        if back == 0 { ");" } else { "));" },
                    );
                    w.line(1, format!("{};", target(&edges[1 - back])), &[n]);
                    continue;
                }
                // A pre-test loop with a single-entry straight-line body and explicit back edge.
                if let Some((arm, bi)) = edges.iter().enumerate().find_map(|(arm, e)| {
                    let j = *idx.get(&e.target?)?;
                    let body = &p.blocks[j];
                    (j > i
                        && !irreducible.contains(&body.address)
                        && pred.get(&body.address) == Some(&1)
                        && body.edges.len() == 1
                        && body.edges[0].target == Some(b.address))
                    .then_some((arm, j))
                }) {
                    w.line(1, "while (true) {".into(), &[n]);
                    w.body(nodes, 2);
                    w.emit(
                        2,
                        n,
                        if arm == 0 { "if (!(" } else { "if (" },
                        if arm == 0 { ")) break;" } else { ") break;" },
                    );
                    w.body(&p.blocks[bi].nodes, 2);
                    w.line(1, "}".into(), &[]);
                    w.line(1, format!("{};", target(&edges[1 - arm])), &[n]);
                    consumed.insert(bi);
                    continue;
                }
            }
            w.body(nodes, 1);
            if nodes.last().is_some_and(|n| n.kind == "return") {
                continue;
            }
            if let Some(n) = control
                && edges.len() == 2
            {
                let arms = edges
                    .iter()
                    .map(|e| {
                        e.target
                            .filter(|_| e.local)
                            .and_then(|a| idx.get(&a).copied())
                    })
                    .collect::<Vec<_>>();
                if let [Some(l), Some(r)] = arms.as_slice() {
                    let (lb, rb) = (&p.blocks[*l], &p.blocks[*r]);
                    if early
                        && l != r
                        && !irreducible.contains(&b.address)
                        && let Some((arm, end, next)) =
                            [(0, *l, *r), (1, *r, *l)].into_iter().find(|(_, end, _)| {
                                let block = &p.blocks[*end];
                                *end > i
                                    && !consumed.contains(end)
                                    && !irreducible.contains(&block.address)
                                    && block.address != f.entry
                                    && pred.get(&block.address) == Some(&1)
                                    && block.edges.is_empty()
                                    && block.nodes.last().is_some_and(|n| {
                                        matches!(n.kind.as_str(), "return" | "stop")
                                    })
                            })
                    {
                        w.emit(
                            1,
                            n,
                            if arm == 0 { "if (" } else { "if (!(" },
                            if arm == 0 { ") {" } else { ")) {" },
                        );
                        w.body(&p.blocks[end].nodes, 2);
                        w.line(1, "}".into(), &[]);
                        consumed.insert(end);
                        if (i + 1..p.blocks.len()).find(|j| !consumed.contains(j)) == Some(next)
                            && pred.get(&p.blocks[next].address) == Some(&1)
                            && !irreducible.contains(&p.blocks[next].address)
                        {
                            fallthrough.insert(next);
                        } else {
                            w.line(1, format!("{};", target(&edges[1 - arm])), &[n]);
                        }
                        continue;
                    }
                    let join = |b: &crate::ir::IrBlock| {
                        if b.edges.len() == 1 {
                            b.edges[0].target
                        } else {
                            None
                        }
                    };
                    let terminal = |b: &crate::ir::IrBlock| {
                        b.nodes
                            .last()
                            .is_some_and(|n| matches!(n.kind.as_str(), "return" | "stop"))
                    };
                    if l != r
                        && !irreducible.contains(&b.address)
                        && !irreducible.contains(&lb.address)
                        && !irreducible.contains(&rb.address)
                        && *l > i
                        && *r > i
                        && pred.get(&lb.address) == Some(&1)
                        && pred.get(&rb.address) == Some(&1)
                        && ((terminal(lb) && terminal(rb))
                            || (join(lb).is_some() && join(lb) == join(rb)))
                    {
                        w.emit(1, n, "if (", ") {");
                        w.body(&p.blocks[*l].nodes, 2);
                        w.line(1, "} else {".into(), &[n]);
                        w.body(&p.blocks[*r].nodes, 2);
                        w.line(1, "}".into(), &[]);
                        if !lb.edges.is_empty() {
                            w.line(1, format!("{};", target(&lb.edges[0])), &[])
                        }
                        consumed.extend([*l, *r]);
                        continue;
                    }
                }
                w.emit(1, n, "if (", &format!(") {};", target(&edges[0])));
                w.line(1, format!("{};", target(&edges[1])), &[n]);
                continue;
            }
            if let Some(e) = edges.first() {
                let ctl = nodes
                    .iter()
                    .filter(|n| n.kind == "jump")
                    .collect::<Vec<_>>();
                if e.target_expression.is_some()
                    && let [n] = ctl.as_slice()
                {
                    w.emit(1, n, "branch_indirect(", ");");
                } else {
                    w.line(1, format!("{};", target(e)), &ctl);
                }
            }
        }
        w.line(0, "}".into(), &[]);
        let mut assembly_to_lines = f
            .blocks
            .iter()
            .flat_map(|b| &b.instructions)
            .map(|i| (i.address, Vec::new()))
            .collect::<BTreeMap<_, _>>();
        let mut ir_to_lines = p
            .eliminated
            .keys()
            .map(|id| (id.clone(), Vec::new()))
            .collect::<BTreeMap<_, _>>();
        for (i, l) in w.lines.iter_mut().enumerate() {
            if let Some(proof) =
                l.ir.iter()
                    .find_map(|id| w.exits.get(id.as_str())?.condition.as_ref())
            {
                if !l.ir.contains(&proof.ir) {
                    l.ir.push(proof.ir.clone());
                    l.ir.sort();
                }
                if !l.instructions.contains(&proof.instruction) {
                    l.instructions.push(proof.instruction);
                    l.instructions.sort_unstable();
                }
            }
            for a in &l.instructions {
                assembly_to_lines.entry(*a).or_default().push(i + 1)
            }
            for id in &l.ir {
                ir_to_lines.entry(id.clone()).or_default().push(i + 1)
            }
        }
        let mut diagnostics = f.diagnostics.clone();
        if !irreducible.is_empty() {
            diagnostics.push(format!(
                "irreducible control flow in {} blocks; entry labels preserved",
                irreducible.len()
            ));
        }
        Pseudocode {
            messages: p
                .blocks
                .iter()
                .flat_map(|b| &b.nodes)
                .filter_map(|n| n.message.as_deref().cloned())
                .collect(),
            import_calls: p
                .blocks
                .iter()
                .flat_map(|b| &b.nodes)
                .filter_map(|n| n.import_call.as_deref().cloned())
                .collect(),
            object_parameters: p.object_parameters.clone(),
            object_calls: p.object_calls.clone(),
            object_callers: p.object_callers.clone(),
            stack_parameters: p.stack_parameters.clone(),
            stack_calls: p.stack_calls.clone(),
            stack_callers: p.stack_callers.clone(),
            result_storage: p.result_storage.clone(),
            storage_accesses: p.storage_accesses.clone(),
            declaration: p.declaration.clone(),
            return_evidence: p.return_evidence.clone(),
            omitted_frame: vec![],
            folded_argument_copies: vec![],
            lines: w.lines,
            assembly_to_lines,
            ir_to_lines,
            diagnostics,
        }
    }
}
