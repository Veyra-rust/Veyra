//! Bit-vector expressions and effect-aware, register/memory SSA.
pub(crate) mod a64_auth;
mod a64_memory;
pub(crate) mod callbacks;
pub(crate) mod fp_abi;
pub mod objc;
pub mod object_args;
mod predication;
pub mod result_storage;
pub mod stack_args;
mod vector;
use crate::{
    Result,
    analysis::{Function, checkpoint},
    decode::{Arg, Flow, Instruction, Operand},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Expr {
    pub bits: u16,
    #[serde(flatten)]
    pub term: Term,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", content = "args", rename_all = "snake_case")]
pub enum Term {
    Constant(u64),
    Register(String),
    Value(String),
    Apply(String, Vec<Expr>),
    Unknown(String),
}
impl Expr {
    fn reg(s: &str, bits: u16) -> Self {
        Self {
            bits,
            term: Term::Register(s.into()),
        }
    }
    fn c(v: u64, bits: u16) -> Self {
        Self {
            bits,
            term: Term::Constant(v & mask(bits)),
        }
    }
    fn op(s: &str, bits: u16, args: Vec<Self>) -> Self {
        Self {
            bits,
            term: Term::Apply(s.into(), args),
        }
    }
    fn unknown(s: &str, bits: u16) -> Self {
        Self {
            bits,
            term: Term::Unknown(s.into()),
        }
    }
    pub(crate) fn cast(self, bits: u16) -> Self {
        if self.bits == bits {
            self
        } else {
            let op = if bits > self.bits { "zext" } else { "trunc" };
            Self::op(op, bits, vec![self])
        }
    }
    pub fn walk(&self, f: &mut impl FnMut(&Expr)) {
        f(self);
        if let Term::Apply(_, a) = &self.term {
            for x in a {
                x.walk(f)
            }
        }
    }
}
fn mask(w: u16) -> u64 {
    if w >= 64 { u64::MAX } else { (1u64 << w) - 1 }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Node {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<Box<objc::Message>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub import_call: Option<Box<crate::calls::ImportedCall>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unresolved_callback: Option<Box<crate::calls::UnresolvedCallback>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call: Option<crate::calls::Call>,
    pub id: String,
    pub sources: Vec<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub origins: Vec<String>,
    pub kind: String,
    pub dest: Option<String>,
    pub expr: Expr,
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incoming: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outputs: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IrBlock {
    pub edges: Vec<crate::analysis::Edge>,
    pub address: u64,
    pub nodes: Vec<Node>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Program {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub object_parameters: Vec<object_args::Parameter>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub object_calls: Vec<object_args::Invocation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub object_callers: Vec<object_args::Invocation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stack_parameters: Vec<stack_args::Parameter>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stack_calls: Vec<stack_args::Transfer>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stack_callers: Vec<stack_args::Transfer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_storage: Option<result_storage::Storage>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub storage_accesses: Vec<result_storage::Access>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_evidence: Option<crate::returns::Evidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pointer_layouts: Option<BTreeMap<usize, crate::calls::PointerLayout>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declaration: Option<crate::calls::Prototype>,
    pub entry: u64,
    pub convention: String,
    pub signature: crate::types::Signature,
    pub frame: crate::frame::Frame,
    pub arguments: Vec<String>,
    pub stack_accesses: Vec<StackAccess>,
    pub blocks: Vec<IrBlock>,
    pub eliminated: BTreeMap<String, Vec<u64>>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialOrd, Ord, PartialEq, Eq)]
pub struct StackAccess {
    pub base: String,
    pub displacement: i64,
    pub bits: u16,
    pub instruction: u64,
}
pub trait CallingConvention {
    fn arguments(&self) -> &[&str];
    fn result(&self) -> &str;
}
#[derive(Clone, Copy)]
pub struct Abi {
    pub volatile: Option<&'static [&'static str]>,
    pub name: &'static str,
    pub args: &'static [&'static str],
    pub ret: &'static str,
}
impl CallingConvention for Abi {
    fn arguments(&self) -> &[&str] {
        self.args
    }
    fn result(&self) -> &str {
        self.ret
    }
}
impl Abi {
    pub fn select(arch: &str, format: &str) -> Self {
        let (name, args, ret): (_, &[_], _) = match arch {
            "x86-64" if format == "Pe" || format == "Coff" => {
                ("Microsoft x64", &["rcx", "rdx", "r8", "r9"], "rax")
            }
            "x86-64" => (
                "System V AMD64",
                &["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
                "rax",
            ),
            "arm64" | "arm64e" => (
                "AAPCS64 integer registers",
                &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
                "x0",
            ),
            "arm32" | "thumb" => ("AAPCS32 integer registers", &["r0", "r1", "r2", "r3"], "r0"),
            _ => ("x86 stack ABI (variant unknown)", &[], "eax"),
        };
        Self {
            name,
            args,
            ret,
            volatile: None,
        }
    }
}
struct Context<'a> {
    arch: &'a str,
    bits: u16,
    abi: Abi,
}
impl Context<'_> {
    fn x86(&self) -> bool {
        self.arch.starts_with("x86")
    }
    fn alias(&self, name: &str) -> Option<(String, u16)> {
        if self.arch.starts_with("arm64") {
            let (root, w) = match name {
                "fp" => ("x29".into(), 64),
                "lr" => ("x30".into(), 64),
                "sp" | "xzr" => (name.into(), 64),
                "wsp" => ("sp".into(), 32),
                "wzr" => ("xzr".into(), 32),
                _ => {
                    let n = name.get(1..)?.parse::<u8>().ok()?;
                    if n > 30 {
                        return None;
                    }
                    match name.as_bytes()[0] {
                        b'x' => (name.into(), 64),
                        b'w' => (format!("x{n}"), 32),
                        _ => return None,
                    }
                }
            };
            return Some((root, w));
        }
        if self.x86() {
            for (wide, dword, word, byte, high) in [
                ("rax", "eax", "ax", "al", Some("ah")),
                ("rbx", "ebx", "bx", "bl", Some("bh")),
                ("rcx", "ecx", "cx", "cl", Some("ch")),
                ("rdx", "edx", "dx", "dl", Some("dh")),
                ("rsi", "esi", "si", "sil", None),
                ("rdi", "edi", "di", "dil", None),
                ("rsp", "esp", "sp", "spl", None),
                ("rbp", "ebp", "bp", "bpl", None),
            ] {
                let width = if name == wide && self.bits == 64 {
                    64
                } else if name == dword {
                    32
                } else if name == word {
                    16
                } else if high == Some(name)
                    || (name == byte && (high.is_some() || self.bits == 64))
                {
                    8
                } else {
                    continue;
                };
                return Some((if self.bits == 64 { wide } else { dword }.into(), width));
            }
            if self.bits == 64 {
                let rest = name.strip_prefix('r')?;
                let (digits, width) = match rest.as_bytes().last()? {
                    b'b' => (&rest[..rest.len() - 1], 8),
                    b'w' => (&rest[..rest.len() - 1], 16),
                    b'd' => (&rest[..rest.len() - 1], 32),
                    _ => (rest, 64),
                };
                let n = digits.parse::<u8>().ok()?;
                if (8..=15).contains(&n) {
                    return Some((format!("r{n}"), width));
                }
            }
            return None;
        }
        match name {
            "sp" | "lr" | "fp" | "ip" => Some((
                match name {
                    "fp" => "r11",
                    "ip" => "r12",
                    _ => name,
                }
                .into(),
                32,
            )),
            _ if name
                .strip_prefix('r')
                .and_then(|n| n.parse::<u8>().ok())
                .is_some_and(|v| v < 13) =>
            {
                Some((name.into(), 32))
            }
            _ => None,
        }
    }
    fn read(&self, name: &str) -> Option<Expr> {
        let (root, w) = self.alias(name)?;
        Some(if root == "xzr" {
            Expr::c(0, w)
        } else if self.x86() && matches!(name, "ah" | "bh" | "ch" | "dh") {
            Expr::op(
                "lshr",
                self.bits,
                vec![Expr::reg(&root, self.bits), Expr::c(8, self.bits)],
            )
            .cast(w)
        } else {
            Expr::reg(&root, self.bits).cast(w)
        })
    }
    fn register_write(&self, root: &str, dst: &Operand, value: Expr) -> Expr {
        if self.x86() && value.bits < 32 {
            let high =
                matches!(&dst.arg, Arg::Reg{name} if matches!(name.as_str(),"ah"|"bh"|"ch"|"dh"));
            let shift = if high { 8 } else { 0 };
            let keep = Expr::c(!(mask(value.bits) << shift), self.bits);
            let preserved = Expr::op("and", self.bits, vec![Expr::reg(root, self.bits), keep]);
            let mut insert = value.cast(self.bits);
            if high {
                insert = Expr::op("shl", self.bits, vec![insert, Expr::c(8, self.bits)]);
            }
            Expr::op("or", self.bits, vec![preserved, insert])
        } else {
            value.cast(self.bits)
        }
    }
    fn addr(&self, a: &Arg, i: &Instruction) -> Option<Expr> {
        let Arg::Mem {
            base,
            index,
            scale,
            index_extend,
            displacement,
            segment,
        } = a
        else {
            return None;
        };
        if !segment.is_empty() {
            return None;
        }
        let mut x = if base == "rip" {
            Expr::c(i.end(), self.bits)
        } else if base.is_empty() {
            Expr::c(0, self.bits)
        } else {
            self.read(base)?
        };
        if !index.is_empty() {
            use crate::decode::RegisterExtension::*;
            let y = self.read(index)?;
            let y = match index_extend {
                Some(Sxtw) if y.bits == 32 => Expr::op("sext", self.bits, vec![y]),
                Some(Uxtw) if y.bits == 32 => y.cast(self.bits),
                Some(Sxtx | Uxtx) if y.bits == 64 => y,
                None if y.bits == self.bits => y,
                _ => return None,
            };
            x = Expr::op(
                "add",
                self.bits,
                vec![
                    x,
                    Expr::op("mul", self.bits, vec![y, Expr::c(*scale as u64, self.bits)]),
                ],
            )
        }
        if *displacement != 0 {
            x = Expr::op(
                "add",
                self.bits,
                vec![x, Expr::c(*displacement as u64, self.bits)],
            )
        }
        Some(x)
    }
    fn val(&self, o: &Operand, w: u16, i: &Instruction) -> Option<Expr> {
        Some(match &o.arg {
            Arg::Reg { name } => {
                let mut value = self.read(name)?;
                if let Some(t) = o.transform {
                    if let Some(ext) = t.extend {
                        if ext.bits() > value.bits || ext.bits() > w {
                            return None;
                        }
                        value = value.cast(ext.bits());
                        if ext.signed() && value.bits < w {
                            value = Expr::op("sext", w, vec![value]);
                        }
                    }
                    value = value.cast(w);
                    if let Some(shift) = t.shift {
                        if u16::from(t.amount) >= w {
                            return None;
                        }
                        use crate::decode::Shift::*;
                        let operator = match shift {
                            Lsl => "shl",
                            Lsr => "lshr",
                            Asr => "ashr",
                            Ror => "ror",
                        };
                        value = Expr::op(operator, w, vec![value, Expr::c(u64::from(t.amount), w)]);
                    }
                }
                value.cast(w)
            }
            Arg::Imm { value } => Expr::c(*value as u64, w),
            Arg::Mem { .. } => Expr::op(
                "load",
                w,
                vec![Expr::reg("memory", 0), self.addr(&o.arg, i)?],
            ),
            _ => return None,
        })
    }
}
fn raw_node(i: &Instruction, n: usize, kind: &str, dest: Option<String>, expr: Expr) -> Node {
    Node {
        message: None,
        import_call: None,
        unresolved_callback: None,
        call: None,
        id: format!("i{:x}_{n}", i.address),
        sources: vec![i.address],
        origins: vec![],
        kind: kind.into(),
        dest,
        expr,
        text: None,
        incoming: vec![],
        outputs: vec![],
    }
}
pub trait Lifter {
    fn lift(&self, i: &Instruction, arch: &str, abi: &Abi) -> Vec<Node>;
}
pub struct ScalarLifter;
impl Lifter for ScalarLifter {
    fn lift(&self, i: &Instruction, arch: &str, abi: &Abi) -> Vec<Node> {
        let c = Context {
            arch,
            bits: if arch.contains("64") { 64 } else { 32 },
            abi: *abi,
        };
        if let Some(cc) = i.predicate {
            return predication::lift(i, &c, cc);
        }
        let m = if matches!(arch, "arm32" | "thumb") {
            i.arm_opcode()
        } else {
            &i.mnemonic
        };
        if arch == "thumb"
            && m.strip_prefix("it").is_some_and(|letters| {
                letters.len() <= 3 && letters.bytes().all(|b| b == b't' || b == b'e')
            })
        {
            return vec![raw_node(i, 0, "nop", None, Expr::c(0, 0))];
        }
        vector::lift(i, &c)
            .or_else(|| scalar(i, &c, m))
            .unwrap_or_else(|| {
                let mut n = raw_node(
                    i,
                    0,
                    "opaque",
                    None,
                    Expr::unknown("unmodeled machine effects", 0),
                );
                n.text = Some(format!("{} {}", i.mnemonic, i.arguments));
                vec![n]
            })
    }
}
fn condition(i: &Instruction, c: &Context) -> Expr {
    let m = i.mnemonic.as_str();
    let first = i.operands.first().and_then(|o| {
        if let Arg::Reg { name } = &o.arg {
            c.read(name)
        } else {
            None
        }
    });
    if let Some(r) = first {
        let w = r.bits;
        if matches!(m, "cbz" | "cbnz") {
            return Expr::op(
                if m == "cbz" { "eq" } else { "ne" },
                1,
                vec![r, Expr::c(0, w)],
            );
        }
        if matches!(m, "tbz" | "tbnz")
            && let Some(Arg::Imm { value }) = i.operands.get(1).map(|o| &o.arg)
        {
            return Expr::op(m, 1, vec![r, Expr::c(*value as u64, w)]);
        }
    }
    let cc = match m
        .trim_start_matches("b.")
        .trim_start_matches('j')
        .trim_start_matches("set")
        .trim_start_matches("cmov")
    {
        "eq" | "e" | "z" => "eq",
        "ne" | "nz" => "ne",
        "lt" | "l" => "slt",
        "le" => "sle",
        "gt" | "g" => "sgt",
        "ge" => "sge",
        "b" | "lo" | "cc" => "ult",
        "be" | "ls" => "ule",
        "a" | "hi" => "ugt",
        "ae" | "hs" | "cs" => "uge",
        "s" | "mi" => "negative",
        "ns" | "pl" => "nonnegative",
        "o" | "vs" => "overflow",
        "no" | "vc" => "no_overflow",
        "p" | "pe" => "parity",
        "np" | "po" => "no_parity",
        _ => return Expr::unknown(m, 1),
    };
    Expr::op(&format!("cc_{cc}"), 1, vec![Expr::reg("flags", 0)])
}
fn stack_instruction(i: &Instruction, c: &Context) -> Option<Vec<Node>> {
    let ops = &i.operands;
    let mut out = vec![];
    let sp = if c.x86() {
        if c.bits == 64 { "rsp" } else { "esp" }
    } else {
        "sp"
    };
    let stack = || Expr::reg(sp, c.bits);
    let add =
        |base: Expr, off: i64| Expr::op("add", c.bits, vec![base, Expr::c(off as u64, c.bits)]);
    let store =
        |addr: Expr, value: Expr| Expr::op("store", 0, vec![Expr::reg("memory", 0), addr, value]);
    let load = |addr: Expr, w: u16| Expr::op("load", w, vec![Expr::reg("memory", 0), addr]);
    let mut put = |kind: &str, dst: &str, e: Expr| {
        out.push(raw_node(i, out.len(), kind, Some(dst.into()), e));
    };
    let step = i64::from(c.bits / 8);
    if c.x86() && !i.modified && ops.len() == 1 && ops[0].width == c.bits {
        match i.mnemonic.as_str() {
            "push" => {
                let v = c.val(&ops[0], c.bits, i)?;
                put("store", "memory", store(add(stack(), -step), v));
                put("assign", sp, add(stack(), -step));
            }
            "pop" => {
                let Arg::Reg { name } = &ops[0].arg else {
                    return None;
                };
                let (root, w) = c.alias(name)?;
                if root == sp || w != c.bits {
                    return None;
                }
                put("assign", &root, load(stack(), w));
                put("assign", sp, add(stack(), step));
            }
            _ => return None,
        }
        return Some(out);
    }
    if matches!(c.arch, "arm32" | "thumb")
        && !i.modified
        && matches!(i.arm_opcode(), "push" | "pop")
        && !ops.is_empty()
    {
        let count = ops.len() as i64;
        let push = i.arm_opcode() == "push";
        for (j, op) in ops.iter().enumerate() {
            let Arg::Reg { name } = &op.arg else {
                return None;
            };
            if name == "sp" {
                return None;
            }
            let off = (j as i64 - if push { count } else { 0 }) * 4;
            if push {
                put("store", "memory", store(add(stack(), off), c.read(name)?));
            } else if name == "pc" {
                put("assign", "return_target", load(add(stack(), off), 32));
            } else {
                let (dst, _) = c.alias(name)?;
                put("assign", &dst, load(add(stack(), off), 32));
            }
        }
        put(
            "assign",
            sp,
            add(stack(), if push { -count * 4 } else { count * 4 }),
        );
        if i.flow == Flow::Return {
            out.push(raw_node(
                i,
                out.len(),
                "return",
                None,
                Expr::reg(c.abi.result(), c.bits),
            ));
        }
        return Some(out);
    }
    None
}

fn scalar(i: &Instruction, c: &Context, m: &str) -> Option<Vec<Node>> {
    let ops = &i.operands;
    if c.arch.starts_with("arm64")
        && let Some(nodes) = a64_auth::lift(i, c)
    {
        return Some(nodes);
    }
    if c.arch.starts_with("arm64")
        && let Some(transfer) = a64_memory::Transfer::decode(m)
    {
        return transfer.lift(i, c);
    }
    if i.relocation.is_none()
        && let Some(nodes) = stack_instruction(i, c)
    {
        return Some(nodes);
    }
    if m.starts_with("loop")
        || m == "xbegin"
        || (i.flow == Flow::Conditional
            && matches!(c.arch, "arm32" | "thumb")
            && !m.starts_with('b')
            && !m.starts_with("cb"))
    {
        let mut effect = raw_node(
            i,
            0,
            "opaque",
            None,
            Expr::unknown("conditional instruction effects", 0),
        );
        effect.text = Some(format!("{} {}", i.mnemonic, i.arguments));
        return Some(vec![
            effect,
            raw_node(
                i,
                1,
                "branch",
                None,
                Expr::unknown("machine branch predicate", 1),
            ),
        ]);
    }
    if i.flow == Flow::Call && i.modified && matches!(c.arch, "arm32" | "thumb") {
        return None;
    }
    match i.flow {
        Flow::Return => {
            let mut n = raw_node(i, 0, "return", None, Expr::reg(c.abi.result(), c.bits));
            n.text = Some("ABI return register, result type unknown".into());
            if matches!(m, "retaa" | "retab" | "retaasppc" | "retabsppc") {
                let mut guard = raw_node(
                    i,
                    0,
                    "guard",
                    None,
                    Expr::unknown("authenticated return", 1),
                );
                guard.text = Some(m.into());
                if matches!(m, "retaa" | "retab") {
                    let op = if m == "retaa" {
                        "ptrauth_auth_ia"
                    } else {
                        "ptrauth_auth_ib"
                    };
                    guard.expr = Expr::op(op, 64, vec![Expr::reg("x30", 64), Expr::reg("sp", 64)]);
                }
                n.id = format!("i{:x}_1", i.address);
                return Some(vec![guard, n]);
            }
            return Some(vec![n]);
        }
        Flow::Call => {
            let expr = a64_auth::call_target(i, c.arch).map_or_else(
                || Expr::unknown("ABI call effects", 0),
                |target| Expr::op("indirect_call", 0, vec![target]),
            );
            let mut n = raw_node(i, 0, "call", None, expr);
            n.text = Some(i.relocation.clone().unwrap_or_else(|| {
                i.target
                    .map_or_else(|| i.arguments.clone(), |a| format!("sub_{a:x}"))
            }));
            return Some(vec![n]);
        }
        Flow::Conditional => return Some(vec![raw_node(i, 0, "branch", None, condition(i, c))]),
        Flow::Jump => {
            return Some(vec![raw_node(
                i,
                0,
                "jump",
                None,
                i.target.map_or_else(
                    || {
                        a64_auth::target(i, c.arch)
                            .unwrap_or_else(|| Expr::unknown("unresolved target", c.bits))
                    },
                    |a| Expr::c(a, c.bits),
                ),
            )]);
        }
        Flow::Stop => {
            let mut n = raw_node(i, 0, "stop", None, Expr::unknown(m, 0));
            n.text = Some(i.mnemonic.clone());
            return Some(vec![n]);
        }
        _ => {}
    }
    if m == "nop" {
        return Some(vec![raw_node(i, 0, "nop", None, Expr::c(0, 0))]);
    }
    if i.modified
        || i.relocation.is_some()
        || ops.iter().enumerate().any(|(n, o)| {
            o.modified
                && !(n > 0
                    && matches!(o.arg, Arg::Reg { .. })
                    && o.transform.is_some()
                    && matches!(
                        m,
                        "add"
                            | "adds"
                            | "sub"
                            | "subs"
                            | "cmp"
                            | "cmn"
                            | "and"
                            | "ands"
                            | "tst"
                            | "orr"
                            | "eor"
                            | "lsl"
                            | "sxtw"
                    ))
        })
    {
        return None;
    }
    let dst = ops.first()?;
    let reg = if let Arg::Reg { name } = &dst.arg {
        c.alias(name)
    } else {
        None
    };
    let width = reg
        .as_ref()
        .map(|(_, w)| *w)
        .or_else(|| (dst.width > 0).then_some(dst.width))?;
    if ![8, 16, 32, 64].contains(&width) {
        return None;
    }
    let read = |n: usize| c.val(ops.get(n)?, width, i);
    if matches!(m, "cmp" | "test" | "tst" | "cmn") && ops.len() == 2 {
        let op = match m {
            "cmp" => "sub",
            "cmn" => "add",
            _ => "and",
        };
        return Some(vec![raw_node(
            i,
            0,
            "assign",
            Some("flags".into()),
            Expr::op(&format!("flags_{op}"), 0, vec![read(0)?, read(1)?]),
        )]);
    }
    if matches!(m, "str" | "stur" | "strb" | "strh") && ops.len() == 2 {
        let w = match m {
            "strb" => 8,
            "strh" => 16,
            _ => width,
        };
        return Some(vec![raw_node(
            i,
            0,
            "store",
            Some("memory".into()),
            Expr::op(
                "store",
                0,
                vec![
                    Expr::reg("memory", 0),
                    c.addr(&ops[1].arg, i)?,
                    read(0)?.cast(w),
                ],
            ),
        )]);
    }
    let mut flags = None;
    let value = match m {
        "lsl"
            if c.arch.starts_with("arm64")
                && ops.len() == 2
                && ops[1].transform.is_some_and(|t| {
                    matches!(t.shift, Some(crate::decode::Shift::Lsl)) && t.extend.is_none()
                }) =>
        {
            read(1)?
        }
        "lsl"
            if c.arch.starts_with("arm64")
                && ops.len() == 3
                && matches!(ops[2].arg,Arg::Imm{value} if (0..i64::from(width)).contains(&value)) =>
        {
            Expr::op("shl", width, vec![read(1)?, read(2)?])
        }
        "csel" if c.arch.starts_with("arm64") && ops.len() == 3 => {
            let code = i.select_condition?;
            let predicate = match code {
                0..=13 => Expr::op(
                    crate::arm::Condition::from_encoding(code)?.test(),
                    1,
                    vec![Expr::reg("flags", 0)],
                ),
                14 | 15 => Expr::c(1, 1),
                _ => return None,
            };
            Expr::op("select", width, vec![predicate, read(1)?, read(2)?])
        }
        "mov" | "movabs" | "movz" if ops.len() == 2 => read(1)?,
        "sxtw"
            if c.arch.starts_with("arm64")
                && ops.len() == 2
                && width == 64
                && ops[1].width == 32
                && ops[1].transform.is_none_or(|t| {
                    t.amount == 0
                        && t.shift.is_none()
                        && t.extend.is_some_and(|e| e.bits() == 32 && e.signed())
                }) =>
        {
            Expr::op("sext", 64, vec![c.val(&ops[1], 32, i)?])
        }
        "movzx" | "movsx" | "movsxd" if c.x86() && ops.len() == 2 => {
            let w = ops[1].width;
            if !matches!(w, 8 | 16 | 32) || w > width {
                return None;
            }
            let source = c.val(&ops[1], w, i)?;
            if m == "movzx" || w == width {
                source.cast(width)
            } else {
                Expr::op("sext", width, vec![source])
            }
        }
        "ldrsb" | "ldrsh" | "ldrsw" | "ldursb" | "ldursh" | "ldursw"
            if !c.x86() && ops.len() == 2 && matches!(ops[1].arg, Arg::Mem { .. }) =>
        {
            let w = if m.ends_with('b') {
                8
            } else if m.ends_with('h') {
                16
            } else {
                32
            };
            Expr::op("sext", width, vec![c.val(&ops[1], w, i)?])
        }
        _ if c.x86() && m.starts_with("set") && ops.len() == 1 && width == 8 => {
            condition(i, c).cast(8)
        }
        _ if c.x86() && m.starts_with("cmov") && ops.len() == 2 => {
            Expr::op("select", width, vec![condition(i, c), read(1)?, read(0)?])
        }
        "ldr" | "ldur" | "ldrb" | "ldrh" if ops.len() == 2 => {
            let w = match m {
                "ldrb" => 8,
                "ldrh" => 16,
                _ => width,
            };
            if !matches!(ops[1].arg, Arg::Mem { .. }) {
                return None;
            }
            c.val(&ops[1], w, i)?.cast(width)
        }
        "lea" if ops.len() == 2 => c.addr(&ops[1].arg, i)?.cast(width),
        "adr" | "adrp" if ops.len() == 2 => read(1)?,
        "add" | "adds" | "sub" | "subs" | "and" | "ands" | "or" | "orr" | "xor" | "eor" | "mul"
        | "imul" => {
            let op = match m {
                "adds" => "add",
                "subs" => "sub",
                "ands" => "and",
                "orr" => "or",
                "eor" => "xor",
                "imul" => "mul",
                s => s,
            };
            if c.x86() && ((m == "mul") || (m == "imul" && ops.len() != 2 && ops.len() != 3)) {
                return None;
            }
            let (left, right) = match ops.len() {
                2 => (read(0)?, read(1)?),
                3 => (read(1)?, read(2)?),
                _ => return None,
            };
            if c.x86() || i.writes_flags {
                flags = Some(Expr::op(
                    &format!("flags_{op}"),
                    0,
                    vec![left.clone(), right.clone()],
                ))
            }
            Expr::op(op, width, vec![left, right])
        }
        _ => return None,
    };
    // Flag operands must see pre-instruction values, including for two-address x86.
    let mut out = vec![];
    if let Some(f) = flags {
        out.push(raw_node(i, 0, "assign", Some("flags".into()), f))
    }
    if let Some((name, _)) = reg {
        if name != "xzr" {
            out.push(raw_node(
                i,
                out.len(),
                "assign",
                Some(name.clone()),
                c.register_write(&name, dst, value),
            ))
        }
    } else if matches!(dst.arg, Arg::Mem { .. }) {
        out.push(raw_node(
            i,
            out.len(),
            "store",
            Some("memory".into()),
            Expr::op(
                "store",
                0,
                vec![Expr::reg("memory", 0), c.addr(&dst.arg, i)?, value],
            ),
        ))
    } else {
        return None;
    }
    Some(out)
}

fn resolve(e: &mut Expr, state: &BTreeMap<String, String>) {
    match &mut e.term {
        Term::Register(s) => e.term = Term::Value(state[s].clone()),
        Term::Apply(_, args) => {
            for a in args {
                resolve(a, state)
            }
        }
        _ => {}
    }
}
fn version(reg: &str, id: &str) -> String {
    format!("{reg}_{id}")
}
fn clobbers(abi: &Abi, r: &str) -> bool {
    if let Some(volatile) = abi.volatile {
        return r == "memory" || volatile.contains(&r);
    }
    match abi.ret {
        "rax" => {
            !matches!(r, "rbx" | "rbp" | "rsp" | "r12" | "r13" | "r14" | "r15")
                && !(abi.name.starts_with("Microsoft") && matches!(r, "rdi" | "rsi"))
        }
        "eax" => !matches!(r, "ebx" | "ebp" | "esi" | "edi" | "esp"),
        "x0" => {
            !matches!(
                r,
                "v8" | "v9" | "v10" | "v11" | "v12" | "v13" | "v14" | "v15"
            ) && r != "sp"
                && !r
                    .strip_prefix('x')
                    .and_then(|n| n.parse::<u8>().ok())
                    .is_some_and(|n| (19..=29).contains(&n))
        }
        _ => {
            r != "sp"
                && !r
                    .strip_prefix('r')
                    .and_then(|n| n.parse::<u8>().ok())
                    .is_some_and(|n| (4..=11).contains(&n))
        }
    }
}
fn output(n: &Node, reg: &str, abi: &Abi) -> bool {
    if reg == "arm_predicate" {
        return n.dest.as_deref() == Some(reg);
    }
    n.dest.as_deref() == Some(reg)
        || matches!(n.kind.as_str(), "opaque" | "opaque_if")
        || (matches!(n.kind.as_str(), "call" | "call_if") && clobbers(abi, reg))
}
pub fn lift(f: &Function, format: &str, lifter: &dyn Lifter) -> Result<Program> {
    lift_with_abi(f, Abi::select(&f.arch, format), lifter)
}
pub fn lift_with_abi(f: &Function, abi: Abi, lifter: &dyn Lifter) -> Result<Program> {
    lift_with_calls(f, abi, lifter, &Default::default())
}
fn apply_call_interface(
    n: &mut Node,
    proto: &crate::calls::Prototype,
    abi: Abi,
    bits: u16,
    tail_transfer: bool,
    callback: Option<&crate::calls::CallbackOrigin>,
) {
    n.kind = "call".into();
    let mut operands = vec![Expr::reg("memory", 0)];
    for arg in &proto.parameters {
        while operands.len() <= arg.position {
            operands.push(Expr::unknown("unobserved argument slot", bits));
        }
        let backing = if arg.register.starts_with('v') {
            128
        } else {
            bits
        };
        operands.push(Expr::reg(&arg.register, backing).cast(arg.bits));
    }
    if let Some(last) = proto.formals.last() {
        while operands.len() < 1 + last.first_operand + last.operand_count.max(1) {
            operands.push(Expr::unknown("unmapped argument", bits));
        }
    }
    for slot in &proto.stack_parameters {
        let idx = 1 + slot.position;
        operands.resize_with(operands.len().max(idx + 1), || {
            Expr::unknown("unobserved argument slot", bits)
        });
        let address = Expr::op(
            "add",
            64,
            vec![
                Expr::reg("sp", 64),
                Expr {
                    bits: 64,
                    term: Term::Constant(slot.offset),
                },
            ],
        );
        operands[idx] = Expr::op(
            "stack_argument",
            slot.bits,
            vec![Expr::reg("memory", 0), address],
        );
    }
    let result_location = proto.result_storage.as_ref().map(|_| {
        let index = operands.len();
        operands.push(Expr::reg("x8", 64));
        crate::calls::ResultLocation {
            register: "x8".into(),
            instruction: n.sources[0],
            operand: index,
        }
    });
    let indirect_target = callback.and_then(|origin| {
        let target = if tail_transfer {
            &n.expr
        } else {
            let Term::Apply(op, parts) = &n.expr.term else {
                return None;
            };
            if op != "indirect_call" {
                return None;
            }
            parts.first()?
        };
        let operand = operands.len();
        operands.push(target.clone());
        Some(crate::calls::IndirectTarget {
            operand,
            origin: origin.clone(),
        })
    });
    n.expr = Expr::op("call", 0, operands);
    let has_result = proto
        .result_storage
        .as_ref()
        .is_none_or(|s| s.byte_size.is_none())
        && proto.result_lanes.is_empty()
        && !proto.unmapped_return
        && proto.return_type.as_ref().is_none_or(|ty| ty.bits != 0);
    let root = if proto.fp_result_bits().is_some() {
        "v0"
    } else {
        abi.ret
    };
    n.call = Some(crate::calls::Call {
        indirect_target,
        stack_pointer: None,
        result_location,
        tail_transfer,
        result_members: proto
            .result_lanes
            .iter()
            .map(|lane| crate::calls::CallMember {
                lane: lane.clone(),
                ssa: version(&lane.register, &n.id),
            })
            .collect(),
        prototype: proto.clone(),
        result_register: has_result.then(|| {
            proto
                .fp_result_bits()
                .map_or_else(|| abi.ret.to_owned(), |bits| crate::calls::view(root, bits))
        }),
        result_ssa: has_result.then(|| version(root, &n.id)),
    });
}
pub(crate) fn lift_with_calls(
    f: &Function,
    abi: Abi,
    lifter: &dyn Lifter,
    interfaces: &crate::calls::Interfaces,
) -> Result<Program> {
    let bits = if f.arch.contains("64") { 64 } else { 32 };
    let mut registers = BTreeMap::new();
    let imports: BTreeMap<_, _> = f
        .references
        .iter()
        .filter_map(|r| Some((r.from, r.import_stub.as_deref()?)))
        .collect();
    let mut slots = BTreeSet::new();
    let mut blocks = vec![];
    for b in &f.blocks {
        checkpoint()?;
        let mut nodes = vec![];
        for i in &b.instructions {
            for op in &i.operands {
                if let Arg::Mem {
                    base,
                    index,
                    displacement,
                    ..
                } = &op.arg
                    && index.is_empty()
                    && matches!(
                        base.as_str(),
                        "sp" | "rsp" | "esp" | "rbp" | "ebp" | "fp" | "x29" | "r11"
                    )
                {
                    slots.insert(StackAccess {
                        base: base.clone(),
                        displacement: *displacement,
                        bits: op.width,
                        instruction: i.address,
                    });
                }
            }
            for mut n in lifter.lift(
                i,
                i.arm_mode.and_then(|m| m.arch()).unwrap_or(&f.arch),
                &abi,
            ) {
                if n.kind == "call" {
                    if let Some(m) = interfaces.messages.get(&i.address) {
                        let mut m = m.clone();
                        m.inputs();
                        m.target_expression = a64_auth::call_target(i, &f.arch);
                        registers.insert("x0".into(), 64);
                        if m.dispatch.stub_selref.is_none() {
                            registers.insert("x1".into(), 64);
                        }
                        n.message = Some(Box::new(m));
                    }
                    if let Some(&stub) = imports.get(&i.address) {
                        use crate::calls::ImportPrototype;
                        let (prototype_status, declaration_dies) = interfaces
                            .import_declarations
                            .get(&i.address)
                            .cloned()
                            .unwrap_or_else(|| {
                                (
                                    if stub.symbol.is_some() {
                                        ImportPrototype::MissingDeclaration
                                    } else {
                                        ImportPrototype::UnresolvedImport
                                    },
                                    Vec::new(),
                                )
                            });
                        if let Some(name) = &stub.symbol {
                            n.text = Some(name.clone());
                        }
                        n.import_call = Some(Box::new(crate::calls::ImportedCall {
                            instruction: i.address,
                            stub: stub.clone(),
                            prototype_status,
                            declaration_dies,
                        }));
                    }
                    n.unresolved_callback = interfaces
                        .unresolved_callbacks
                        .get(&i.address)
                        .cloned()
                        .map(Box::new);
                }
                let tail = n.kind == "jump" && interfaces.sites.contains_key(&i.address);
                if (tail || n.kind == "call")
                    && let Some(proto) = interfaces.sites.get(&i.address)
                {
                    apply_call_interface(
                        &mut n,
                        proto,
                        abi,
                        bits,
                        tail,
                        interfaces.callback_origins.get(&i.address),
                    );
                    if let Some(m) = &n.message
                        && m.dispatch.stub_selref.is_some()
                        && let Term::Apply(_, args) = &mut n.expr.term
                    {
                        args[2] = m.selector_expression.clone();
                    }
                    if let Some(m) = &mut n.message
                        && let Some(target) = &m.target_expression
                        && let Term::Apply(_, args) = &mut n.expr.term
                    {
                        m.target_operand = Some(args.len());
                        args.push(target.clone());
                    }
                    for lane in &proto.result_lanes {
                        registers.insert(lane.register.clone(), 128);
                    }
                    if proto.fp_result_bits().is_some() {
                        registers.insert("v0".into(), 128);
                    }
                }
                n.expr.walk(&mut |e| {
                    if let Term::Register(s) = &e.term {
                        registers.insert(s.clone(), e.bits);
                    }
                });
                if let Some(dst) = &n.dest {
                    registers.insert(dst.clone(), n.expr.bits);
                }
                nodes.push(n);
                if tail {
                    nodes.push(raw_node(i, 1, "return", None, Expr::reg(abi.ret, bits)));
                }
            }
        }
        blocks.push(IrBlock {
            edges: b.edges.clone(),
            address: b.address,
            nodes,
        })
    }
    let vector_result = if f.arch.starts_with("arm64") {
        "v0"
    } else {
        "xmm0"
    };
    let declared_fp = interfaces
        .declaration
        .as_ref()
        .and_then(|d| d.fp_result_bits());
    let vector_candidate = interfaces.declaration.is_none()
        && (!interfaces.fp_caller_uses.is_empty()
            || blocks.iter().flat_map(|b| &b.nodes).any(|n| {
                n.dest.as_deref() == Some(vector_result)
                    || n.call
                        .as_ref()
                        .is_some_and(|c| c.prototype.fp_result_bits().is_some())
            }));
    let result_lanes = match &interfaces.declaration {
        Some(d) => d.result_lanes.clone(),
        None => fp_abi::observed_lanes(&interfaces.fp_caller_uses),
    };
    if !result_lanes.is_empty() {
        let values: Vec<_> = result_lanes
            .iter()
            .map(|l| {
                registers.insert(l.register.clone(), 128);
                Expr::reg(&l.register, 128).cast(l.bits)
            })
            .collect();
        for ret in blocks
            .iter_mut()
            .flat_map(|b| &mut b.nodes)
            .filter(|n| n.kind == "return")
        {
            let op = if interfaces.declaration.is_some() {
                "hfa_return"
            } else {
                "observed_fp_lanes"
            };
            ret.expr = Expr::op(op, 0, values.clone());
        }
    } else if declared_fp.is_some() || vector_candidate {
        registers.insert(vector_result.into(), 128);
        for ret in blocks
            .iter_mut()
            .flat_map(|b| &mut b.nodes)
            .filter(|n| n.kind == "return")
        {
            let v = Expr::reg(vector_result, 128);
            if let Some(bits) = declared_fp {
                ret.expr = v.cast(bits);
            } else {
                ret.expr = Expr::op("abi_return_candidates", 0, vec![ret.expr.clone(), v]);
                ret.text = Some("integer and vector result registers (inferred)".into());
            }
        }
    }
    if f.arch.starts_with("arm64") && abi.volatile.is_none() {
        let saved = (8..=15)
            .map(|i| format!("v{i}"))
            .filter(|r| registers.contains_key(r))
            .collect::<Vec<_>>();
        for b in &mut blocks {
            if saved.is_empty() {
                break;
            }
            let mut nodes = Vec::new();
            for n in b.nodes.drain(..) {
                let call = n.kind == "call";
                nodes.push(n);
                if call {
                    let call = nodes.last().unwrap();
                    let pc = call.sources[0];
                    for r in &saved {
                        nodes.push(Node {
                            id: format!("i{pc:x}_preserve_{r}"),
                            sources: vec![pc],
                            dest: Some(r.clone()),
                            expr: Expr::op(
                                "insert_low",
                                128,
                                vec![
                                    Expr::unknown("call-clobbered upper SIMD bits", 128),
                                    Expr::reg(r, 128).cast(64),
                                ],
                            ),
                            kind: "assign".into(),
                            origins: vec![],
                            incoming: vec![],
                            outputs: vec![],
                            text: None,
                            message: None,
                            import_call: None,
                            unresolved_callback: None,
                            call: None,
                        });
                    }
                }
            }
            b.nodes = nodes;
        }
    }
    registers.entry(abi.ret.into()).or_insert(bits);
    registers.entry("memory".into()).or_insert(0);
    if registers.len().saturating_mul(blocks.len()) > 1_000_000 {
        return Err("SSA state limit exceeded".into());
    }
    let mut preds = BTreeMap::<u64, Vec<u64>>::new();
    for b in &f.blocks {
        for e in &b.edges {
            if let Some(t) = e.target.filter(|_| e.local) {
                preds.entry(t).or_default().push(b.address);
            }
        }
    }
    for ps in preds.values_mut() {
        ps.sort_unstable();
        ps.dedup()
    }
    let join = |a: u64| preds.get(&a).map_or(0, Vec::len) + usize::from(a == f.entry) > 1;
    let mut exits = BTreeMap::<(u64, String), String>::new();
    for b in &blocks {
        for r in registers.keys() {
            if let Some(n) = b.nodes.iter().rev().find(|n| output(n, r, &abi)) {
                exits.insert((b.address, r.clone()), version(r, &n.id));
            } else if join(b.address) {
                exits.insert((b.address, r.clone()), format!("{r}_phi_{:x}", b.address));
            }
        }
    }
    fn outgoing(
        mut a: u64,
        r: &str,
        preds: &BTreeMap<u64, Vec<u64>>,
        exits: &mut BTreeMap<(u64, String), String>,
    ) -> String {
        let mut path = vec![];
        let value = loop {
            if let Some(v) = exits.get(&(a, r.to_owned())) {
                break v.clone();
            }
            path.push(a);
            match preds.get(&a).and_then(|p| p.first()) {
                Some(p) => a = *p,
                None => break format!("{r}_in"),
            }
        };
        for a in path {
            exits.insert((a, r.into()), value.clone());
        }
        value
    }
    let mut return_memory = BTreeMap::new();
    for b in &mut blocks {
        checkpoint()?;
        let mut state = BTreeMap::new();
        let mut phis = vec![];
        let ps = preds.get(&b.address).cloned().unwrap_or_default();
        for (r, &w) in &registers {
            let initial = format!("{r}_in");
            let v = if join(b.address) {
                let dest = format!("{r}_phi_{:x}", b.address);
                let mut values = vec![];
                let mut incoming = vec![];
                if b.address == f.entry {
                    incoming.push("entry".into());
                    values.push(Expr {
                        bits: w,
                        term: Term::Value(initial.clone()),
                    });
                }
                for &p in &ps {
                    incoming.push(format!("{p:#x}"));
                    values.push(Expr {
                        bits: w,
                        term: Term::Value(outgoing(p, r, &preds, &mut exits)),
                    });
                }
                phis.push(Node {
                    message: None,
                    import_call: None,
                    unresolved_callback: None,
                    call: None,
                    id: dest.clone(),
                    sources: vec![b.address],
                    origins: vec![],
                    kind: "phi".into(),
                    dest: Some(dest.clone()),
                    expr: Expr::op("phi", w, values),
                    text: None,
                    incoming,
                    outputs: vec![],
                });
                dest
            } else if let Some(p) = ps.first() {
                outgoing(*p, r, &preds, &mut exits)
            } else {
                initial
            };
            state.insert(r.clone(), v);
        }
        for n in &mut b.nodes {
            resolve(&mut n.expr, &state);
            if let Some(m) = &mut n.message {
                if let Some(t) = &mut m.target_expression {
                    resolve(t, &state);
                }
                resolve(&mut m.receiver, &state);
                resolve(&mut m.selector_expression, &state);
                if n.call.is_some()
                    && let Term::Apply(_, a) = &n.expr.term
                {
                    m.explicit_arguments = a[3..m.target_operand.unwrap_or(a.len())].to_vec();
                }
            }
            if let Some(c) = &mut n.call
                && (c.prototype.variadic || c.indirect_target.is_some())
            {
                c.stack_pointer = Some(Expr {
                    bits: 64,
                    term: Term::Value(state.get("sp").cloned().unwrap_or_else(|| "sp_in".into())),
                });
            }
            if interfaces.macho && n.kind == "return" {
                return_memory.insert(n.id.clone(), state["memory"].clone());
            }
            if matches!(n.kind.as_str(), "opaque" | "opaque_if" | "call" | "call_if") {
                // Explicit state snapshot and fresh definitions prevent propagation across unknown effects.
                if n.call.is_none() {
                    let inputs = registers
                        .iter()
                        .map(|(r, &w)| Expr {
                            bits: w,
                            term: Term::Value(state[r].clone()),
                        })
                        .collect();
                    let before = Expr::op("machine_state", 0, inputs);
                    if let Term::Apply(op, parts) = &mut n.expr.term
                        && op == "indirect_call"
                    {
                        parts.push(before);
                    } else {
                        n.expr = if matches!(n.kind.as_str(), "opaque_if" | "call_if") {
                            Expr::op("guarded_effect", 0, vec![n.expr.clone(), before])
                        } else {
                            before
                        };
                    }
                }
                for r in registers.keys() {
                    if !output(n, r, &abi) {
                        continue;
                    }
                    state.insert(r.clone(), version(r, &n.id));
                    n.outputs.push(version(r, &n.id));
                }
            }
            if let Some(r) = &mut n.dest {
                let v = version(r, &n.id);
                state.insert(r.clone(), v.clone());
                *r = v;
            }
        }
        phis.append(&mut b.nodes);
        b.nodes = phis;
    }
    if !interfaces.messages.is_empty() {
        objc::provenance(&mut blocks);
    }
    let frame = crate::frame::recover(&blocks, &f.arch);
    let mut signature = crate::types::signature_with_frame(&blocks, &abi, &frame);
    if interfaces.macho {
        signature.result_lanes = result_lanes;
        fp_abi::analyze(
            &blocks,
            &mut signature,
            declared_fp,
            &interfaces.fp_caller_uses,
        );
        if let Some(bits) = signature.fp_result_bits
            && declared_fp.is_none()
        {
            for ret in blocks
                .iter_mut()
                .flat_map(|b| &mut b.nodes)
                .filter(|n| n.kind == "return")
            {
                if let Term::Apply(op, a) = &ret.expr.term
                    && op == "abi_return_candidates"
                {
                    ret.expr = a[1].clone().cast(bits);
                    ret.text = Some(format!(
                        "{} result candidate (inferred)",
                        signature.candidate_result_register
                    ));
                }
            }
        }
    }
    let (mut stack_parameters, stack_calls) = if interfaces.macho {
        stack_args::analyze(f.entry, &blocks, interfaces.declaration.as_ref(), &f.graph)
    } else {
        (vec![], vec![])
    };
    if interfaces.declaration.is_none() && !stack_parameters.is_empty() {
        let (gprs, simd) = crate::calls::inferred_register_counts(&signature, &abi);
        for (i, s) in stack_parameters.iter_mut().enumerate() {
            s.position = gprs + simd + i;
        }
    }
    let (object_parameters, object_calls) = if interfaces.macho {
        object_args::analyze(
            f.entry,
            &blocks,
            interfaces.declaration.as_ref(),
            &stack_parameters,
        )
    } else {
        (vec![], vec![])
    };
    let declared_storage = interfaces
        .declaration
        .as_ref()
        .and_then(|d| d.result_storage.as_ref());
    let (mut result_storage, storage_accesses) = if interfaces.macho {
        result_storage::analyze(
            f.entry,
            &blocks,
            &return_memory,
            declared_storage,
            interfaces.declaration.is_none(),
        )
    } else {
        (None, Vec::new())
    };
    if let Some(storage) = &mut result_storage {
        storage.caller_reads.clone_from(&interfaces.storage_reads);
        storage.incomplete |= !f.diagnostics.is_empty()
            || blocks.iter().any(|b| {
                b.edges.iter().any(|e| !e.local)
                    && b.nodes.last().is_none_or(|n| n.kind != "return")
            });
    }
    if declared_storage.is_some() {
        signature.candidate_result_register = "x8 (entry address)".into();
        for n in blocks
            .iter_mut()
            .flat_map(|b| &mut b.nodes)
            .filter(|n| n.kind == "return")
        {
            n.expr = Expr::op(
                "indirect_result",
                0,
                vec![
                    Expr {
                        bits: 64,
                        term: Term::Value("x8_in".into()),
                    },
                    Expr {
                        bits: 0,
                        term: Term::Value(return_memory[&n.id].clone()),
                    },
                ],
            );
        }
    }
    let unmapped_return = interfaces
        .declaration
        .as_ref()
        .is_some_and(|d| d.unmapped_return);
    if unmapped_return {
        signature.candidate_result_register = "unmapped".into();
        for n in blocks
            .iter_mut()
            .flat_map(|b| &mut b.nodes)
            .filter(|n| n.kind == "return")
        {
            n.expr = Expr::unknown("unmapped declared return", 0);
        }
    } else if !signature.result_lanes.is_empty() {
        signature.candidate_result_register = signature
            .result_lanes
            .iter()
            .map(|l| l.abi_register.as_str())
            .collect::<Vec<_>>()
            .join(", ");
    }
    let return_evidence = interfaces.layouts.as_ref().map(|_| {
        crate::returns::collect(
            &blocks,
            f.entry,
            &frame,
            interfaces,
            signature.fp_result_bits,
        )
    });
    if let Some(ty) = interfaces
        .declaration
        .as_ref()
        .and_then(|d| d.return_type.as_ref())
    {
        for n in blocks
            .iter_mut()
            .flat_map(|b| &mut b.nodes)
            .filter(|n| n.kind == "return")
        {
            if declared_storage.is_none() && !unmapped_return && signature.result_lanes.is_empty() {
                n.expr = if ty.bits == 0 {
                    Expr::op("void", 0, vec![])
                } else {
                    n.expr.clone().cast(ty.bits)
                };
            }
            n.text = Some("DWARF return type".into());
        }
    }
    let convention = if !signature.result_lanes.is_empty() {
        "AAPCS64 SIMD result registers"
    } else if interfaces.macho
        && (signature.fp_result_bits.is_some()
            || signature
                .parameters
                .iter()
                .any(|p| p.register.starts_with('v')))
    {
        "AAPCS64 scalar registers"
    } else {
        abi.name
    };
    Ok(Program {
        object_parameters,
        object_calls,
        object_callers: interfaces.object_callers.clone(),
        stack_parameters,
        stack_calls,
        stack_callers: interfaces.stack_callers.clone(),
        result_storage,
        storage_accesses,
        return_evidence,
        pointer_layouts: interfaces.layouts.clone(),
        declaration: interfaces.declaration.clone(),
        entry: f.entry,
        frame,
        arguments: signature
            .parameters
            .iter()
            .map(|p| p.register.clone())
            .collect(),
        signature,
        convention: format!("{convention} (inferred)"),
        stack_accesses: slots.into_iter().collect(),
        blocks,
        eliminated: BTreeMap::new(),
    })
}
pub trait Pass {
    fn run(&self, program: &mut Program);
}
pub struct Simplify;
fn compare_flags(condition: &str, flags: &Expr) -> Option<bool> {
    let Term::Apply(op, operands) = &flags.term else {
        return None;
    };
    let [left, right] = operands.as_slice() else {
        return None;
    };
    let (Term::Constant(a), Term::Constant(b)) = (&left.term, &right.term) else {
        return None;
    };
    let width = left.bits;
    if !(1..=64).contains(&width) || right.bits != width || op != "flags_sub" {
        return None;
    }
    let sign = 1u64 << (width - 1);
    let difference = a.wrapping_sub(*b) & mask(width);
    let negative = difference & sign != 0;
    let overflow = ((a ^ b) & (a ^ difference) & sign) != 0;
    let parity = (difference as u8).count_ones().is_multiple_of(2);
    Some(match condition {
        "cc_eq" => a == b,
        "cc_ne" => a != b,
        "cc_arm_lo" | "cc_ult" => a < b,
        "cc_arm_ls" | "cc_ule" => a <= b,
        "cc_arm_hi" | "cc_ugt" => a > b,
        "cc_arm_hs" | "cc_uge" => a >= b,
        "cc_slt" => negative != overflow,
        "cc_sle" => a == b || negative != overflow,
        "cc_sgt" => a != b && negative == overflow,
        "cc_sge" => negative == overflow,
        "cc_negative" => negative,
        "cc_nonnegative" => !negative,
        "cc_overflow" => overflow,
        "cc_no_overflow" => !overflow,
        "cc_parity" => parity,
        "cc_no_parity" => !parity,
        _ => return None,
    })
}
impl Pass for Simplify {
    fn run(&self, p: &mut Program) {
        let mut known = BTreeMap::<String, (Expr, Vec<u64>, Vec<String>)>::new();
        fn fold(
            e: &mut Expr,
            known: &BTreeMap<String, (Expr, Vec<u64>, Vec<String>)>,
            src: &mut Vec<u64>,
            ids: &mut Vec<String>,
        ) {
            if let Term::Value(v) = &e.term {
                if let Some((x, s, o)) = known.get(v) {
                    *e = x.clone();
                    src.extend(s);
                    ids.extend(o.iter().cloned())
                }
                return;
            }
            let Term::Apply(op, a) = &mut e.term else {
                return;
            };
            for x in a.iter_mut() {
                fold(x, known, src, ids)
            }
            let constant = |x: &Expr| {
                if let Term::Constant(c) = x.term {
                    Some(c)
                } else {
                    None
                }
            };
            let same = a.len() == 2 && a[0] == a[1];
            let simplified = match (op.as_str(), a.as_slice()) {
                (cc, [flags]) if cc.starts_with("cc_") => {
                    compare_flags(cc, flags).map(|v| Expr::c(u64::from(v), 1))
                }
                ("trunc" | "zext", [x]) if constant(x).is_some() => {
                    Some(Expr::c(constant(x).unwrap(), e.bits))
                }
                ("sext", [x]) if (1..=64).contains(&x.bits) => constant(x).map(|v| {
                    let shift = 64 - x.bits;
                    Expr::c((((v << shift) as i64) >> shift) as u64, e.bits)
                }),
                ("when", [cond, yes, no]) => {
                    constant(cond).map(|v| if v == 0 { no.clone() } else { yes.clone() })
                }
                ("select", [cond, yes, no]) if !must_evaluate(yes) && !must_evaluate(no) => {
                    constant(cond).map(|v| if v == 0 { no.clone() } else { yes.clone() })
                }
                ("trunc", [x]) => {
                    if let Term::Apply(op, y) = &x.term {
                        (op == "zext" && y[0].bits == e.bits).then(|| y[0].clone())
                    } else {
                        None
                    }
                }
                ("phi", args) if !args.is_empty() && args.iter().all(|x| *x == args[0]) => {
                    Some(args[0].clone())
                }
                ("xor" | "sub", [_, _]) if same => Some(Expr::c(0, e.bits)),
                ("and" | "or", [x, _]) if same => Some(x.clone()),
                ("add" | "sub" | "or" | "xor", [x, y]) if constant(y) == Some(0) => Some(x.clone()),
                ("mul", [x, y]) if constant(y) == Some(1) => Some(x.clone()),
                (op, [x, y]) => constant(x).zip(constant(y)).and_then(|(l, r)| {
                    Some(Expr::c(
                        match op {
                            "add" => l.wrapping_add(r),
                            "sub" => l.wrapping_sub(r),
                            "mul" => l.wrapping_mul(r),
                            "shl" => l.checked_shl(u32::try_from(r).ok()?).unwrap_or(0),
                            "ashr" | "ror"
                                if (1..=64).contains(&e.bits) && r < u64::from(e.bits) =>
                            {
                                let pad = 64 - e.bits;
                                if op == "ashr" {
                                    (((l << pad) as i64 >> pad) >> r) as u64
                                } else if r == 0 {
                                    l
                                } else {
                                    (l >> r) | (l << (u64::from(e.bits) - r))
                                }
                            }
                            "lshr" => l.checked_shr(u32::try_from(r).ok()?).unwrap_or(0),
                            "and" => l & r,
                            "or" => l | r,
                            "xor" => l ^ r,
                            "eq" => u64::from(l == r),
                            "ne" => u64::from(l != r),
                            _ => return None,
                        },
                        e.bits,
                    ))
                }),
                _ => None,
            };
            if let Some(s) = simplified {
                *e = s
            }
        }
        for b in &mut p.blocks {
            for n in &mut b.nodes {
                fold(&mut n.expr, &known, &mut n.sources, &mut n.origins);
                if n.kind == "phi"
                    && let Term::Apply(op, v) = &n.expr.term
                    && op == "phi"
                {
                    let d = n.dest.as_deref().unwrap_or("");
                    let other = v
                        .iter()
                        .filter(|e| !matches!(&e.term,Term::Value(x) if x==d))
                        .collect::<Vec<_>>();
                    if let Some(&first) = other.first()
                        && other.iter().all(|&x| x == first)
                    {
                        n.expr = first.clone();
                    }
                }
                n.origins.sort();
                n.origins.dedup();
                n.sources.sort_unstable();
                n.sources.dedup();
                if let Some(d) = &n.dest
                    && (matches!(n.expr.term, Term::Constant(_) | Term::Value(_))
                        || matches!(&n.expr.term,Term::Apply(op,args) if op=="flags_sub" && args.iter().all(|a|matches!(a.term,Term::Constant(_)))))
                    && n.origins.len() < 128
                    && n.sources.len() < 128
                {
                    known.insert(
                        d.clone(),
                        (
                            n.expr.clone(),
                            n.sources.clone(),
                            n.origins
                                .iter()
                                .cloned()
                                .chain(std::iter::once(n.id.clone()))
                                .collect(),
                        ),
                    );
                }
            }
        }
    }
}
pub struct DeadCode;
impl Pass for DeadCode {
    fn run(&self, p: &mut Program) {
        let mut needed = BTreeSet::new();
        let mut defs = BTreeMap::new();
        for b in &p.blocks {
            for n in &b.nodes {
                if let Some(d) = &n.dest {
                    defs.insert(d.clone(), n);
                }
                if !matches!(n.kind.as_str(), "assign" | "phi" | "nop") || must_evaluate(&n.expr) {
                    needed.insert(n.id.clone());
                }
            }
        }
        let mut work = p
            .blocks
            .iter()
            .flat_map(|b| &b.nodes)
            .filter(|n| needed.contains(&n.id))
            .collect::<Vec<_>>();
        while let Some(n) = work.pop() {
            n.expr.walk(&mut |e| {
                if let Term::Value(d) = &e.term
                    && let Some(def) = defs.get(d)
                    && needed.insert(def.id.clone())
                {
                    work.push(*def)
                }
            })
        }
        for b in &mut p.blocks {
            b.nodes.retain(|n| {
                if needed.contains(&n.id) {
                    true
                } else {
                    p.eliminated.insert(n.id.clone(), n.sources.clone());
                    false
                }
            })
        }
    }
}
pub(crate) fn must_evaluate(e: &Expr) -> bool {
    let mut yes = false;
    e.walk(&mut |x| {
        if matches!(&x.term,Term::Apply(n,_) if matches!(n.as_str(),"load"|"load_aligned") || n.starts_with("ptrauth_auth_")) {
            yes = true
        }
    });
    yes
}
pub fn optimize(p: &mut Program) {
    Simplify.run(p);
    NormalizeFlow.run(p);
    DeadCode.run(p);
}

pub(crate) fn zero_edges(
    blocks: &[IrBlock],
    entry: u64,
) -> BTreeMap<u64, (Expr, String, Vec<u64>)> {
    // A full-width equality on the only edge entering a return block
    // determines that same SSA value even across the epilogue.
    let mut incoming = BTreeMap::<u64, usize>::new();
    let mut facts = BTreeMap::new();
    for block in blocks {
        for e in &block.edges {
            if let Some(t) = e.target.filter(|_| e.local) {
                *incoming.entry(t).or_default() += 1;
            }
        }
        let Some(branch) = block.nodes.last().filter(|n| n.kind == "branch") else {
            continue;
        };
        let Term::Apply(test, operands) = &branch.expr.term else {
            continue;
        };
        let [value, zero] = operands.as_slice() else {
            continue;
        };
        let register = matches!(value.term, Term::Value(_))
            || matches!(&value.term, Term::Apply(op, a) if op == "trunc"
                && matches!(a.as_slice(), [v] if matches!(v.term, Term::Value(_))));
        if !register || zero.term != Term::Constant(0) || value.bits != zero.bits {
            continue;
        }
        let edge = match test.as_str() {
            "eq" => "taken",
            "ne" => "fallthrough",
            _ => continue,
        };
        if let Some(to) = block
            .edges
            .iter()
            .find(|e| e.local && e.kind == edge)
            .and_then(|e| e.target)
        {
            facts.insert(
                to,
                (value.clone(), branch.id.clone(), branch.sources.clone()),
            );
        }
    }
    facts.retain(|addr, _| *addr != entry && incoming.get(addr) == Some(&1));
    facts
}

pub struct NormalizeFlow;
impl Pass for NormalizeFlow {
    fn run(&self, p: &mut Program) {
        let facts = zero_edges(&p.blocks, p.entry);
        for block in &mut p.blocks {
            if let Some((v, id, sites)) = facts.get(&block.address)
                && let Some(ret) = block
                    .nodes
                    .last_mut()
                    .filter(|n| n.kind == "return" && n.expr == *v)
            {
                ret.expr = Expr::c(0, v.bits);
                ret.sources.extend(sites);
                ret.sources.sort_unstable();
                ret.sources.dedup();
                ret.origins.push(id.clone());
            }
        }
        for block in &mut p.blocks {
            if block.edges.len() != 2 {
                continue;
            }
            let Some(branch) = block.nodes.last_mut().filter(|n| n.kind == "branch") else {
                continue;
            };
            let (taken, fallthrough) = (&block.edges[0], &block.edges[1]);
            let keep = match branch.expr.term {
                Term::Constant(0) => 1,
                Term::Constant(_) => 0,
                _ if taken.target.is_some() && taken.target == fallthrough.target => 0,
                _ => continue,
            };
            let mut edge = block.edges[keep].clone();
            edge.kind = "jump".into();
            branch.kind = "jump".into();
            branch.expr = edge.target.map_or_else(
                || Expr::unknown("unresolved target", 64),
                |a| Expr::c(a, 64),
            );
            block.edges = vec![edge];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn constants_keep_bit_width() {
        assert_eq!(Expr::c(u64::MAX, 8).term, Term::Constant(255));
        assert_eq!(Expr::c(256, 8).term, Term::Constant(0));
    }
    #[test]
    fn subregisters_zero_extend_in_64_bit_modes() {
        for (arch, low, root) in [("arm64", "w9", "x9"), ("x86-64", "r12d", "r12")] {
            let c = Context {
                arch,
                bits: 64,
                abi: Abi::select(arch, "Elf"),
            };
            assert_eq!(c.alias(low), Some((root.into(), 32)));
            assert_eq!(c.read(low).unwrap().bits, 32);
        }
    }
}
