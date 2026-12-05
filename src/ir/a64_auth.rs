//! Pointer authentication intrinsics describe runtime operations. They never
//! resolve a pointer or introduce a static control-flow destination.
use super::{Context, Expr, Node, raw_node};
use crate::decode::{Arg, Instruction, Operand, Shift};

fn xreg(op: &Operand) -> Option<&str> {
    let Arg::Reg { name } = &op.arg else {
        return None;
    };
    if op.modified || op.width != 64 {
        return None;
    }
    match name.as_str() {
        "fp" => Some("x29"),
        "lr" => Some("x30"),
        "sp" | "xzr" => Some(name),
        _ if name.strip_prefix('x')?.parse::<u8>().ok()? <= 30 => Some(name),
        _ => None,
    }
}
fn register(name: &str) -> Expr {
    if name == "xzr" {
        Expr::c(0, 64)
    } else {
        Expr::reg(name, 64)
    }
}

pub(crate) fn target(i: &Instruction, arch: &str) -> Option<Expr> {
    if !arch.starts_with("arm64") || i.target.is_some() || i.relocation.is_some() || i.modified {
        return None;
    }
    match (i.mnemonic.as_str(), i.operands.as_slice()) {
        ("br", [p]) => Some(register(xreg(p)?)),
        ("braa" | "braaz" | "brab" | "brabz", _) => authenticated_target(i),
        _ => None,
    }
}

pub(crate) fn call_target(i: &Instruction, arch: &str) -> Option<Expr> {
    if !arch.starts_with("arm64") || i.target.is_some() || i.relocation.is_some() || i.modified {
        return None;
    }
    match i.mnemonic.as_str() {
        "blr" => {
            let [p] = i.operands.as_slice() else {
                return None;
            };
            Some(register(xreg(p)?))
        }
        "blraa" | "blraaz" | "blrab" | "blrabz" => authenticated_target(i),
        _ => None,
    }
}
fn authenticated_target(i: &Instruction) -> Option<Expr> {
    let key = match i.mnemonic.as_str() {
        "braa" | "braaz" | "blraa" | "blraaz" => "ptrauth_auth_ia",
        "brab" | "brabz" | "blrab" | "blrabz" => "ptrauth_auth_ib",
        _ => return None,
    };
    let (pointer, modifier) = match i.operands.as_slice() {
        [p, m] if !i.mnemonic.ends_with('z') => (xreg(p)?, register(xreg(m)?)),
        [p] if i.mnemonic.ends_with('z') => (xreg(p)?, Expr::c(0, 64)),
        _ => return None,
    };
    Some(Expr::op(key, 64, vec![register(pointer), modifier]))
}

pub(super) fn lift(i: &Instruction, c: &Context) -> Option<Vec<Node>> {
    if i.relocation.is_some() || i.modified {
        return None;
    }
    if i.mnemonic == "movk" {
        let [dst, imm] = i.operands.as_slice() else {
            return None;
        };
        let Arg::Reg { name } = &dst.arg else {
            return None;
        };
        let Arg::Imm { value } = imm.arg else {
            return None;
        };
        let (root, bits) = c.alias(name)?;
        let shift = match imm.transform {
            Some(t) if matches!(t.shift, Some(Shift::Lsl)) && t.extend.is_none() => t.amount,
            None if !imm.modified => 0,
            _ => return None,
        };
        if dst.modified
            || !matches!(bits, 32 | 64)
            || !shift.is_multiple_of(16)
            || u16::from(shift) >= bits
        {
            return None;
        }
        let preserved = Expr::op(
            "and",
            bits,
            vec![c.read(name)?, Expr::c(!(0xffff_u64 << shift), bits)],
        );
        let inserted = Expr::c(u64::from(u16::try_from(value).ok()?) << shift, bits);
        if root == "xzr" {
            return Some(vec![raw_node(i, 0, "nop", None, Expr::c(0, 0))]);
        }
        return Some(vec![raw_node(
            i,
            0,
            "assign",
            Some(root.clone()),
            c.register_write(&root, dst, Expr::op("or", bits, vec![preserved, inserted])),
        )]);
    }
    let intrinsic = match i.mnemonic.as_str() {
        "pacibsp" => "ptrauth_sign_ib",
        "paciasp" => "ptrauth_sign_ia",
        "autibsp" => "ptrauth_auth_ib",
        "autiasp" => "ptrauth_auth_ia",
        "autda" => "ptrauth_auth_da",
        "autdb" => "ptrauth_auth_db",
        _ => return None,
    };
    let (reg, modifier) = match i.operands.as_slice() {
        [] if i.mnemonic.ends_with("sp") => ("x30", "sp"),
        [p, m] if !i.mnemonic.ends_with("sp") => (xreg(p)?, xreg(m)?),
        _ => return None,
    };
    if reg == "xzr" {
        return None;
    }
    Some(vec![raw_node(
        i,
        0,
        "assign",
        Some(reg.into()),
        Expr::op(intrinsic, 64, vec![register(reg), register(modifier)]),
    )])
}
