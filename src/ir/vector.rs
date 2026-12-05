//! Scalar floating-point and packed integer operations over architectural register bits.
use super::{Context, Expr, Node, raw_node};
use crate::decode::{Arg, Flow, Instruction, Operand};

pub(super) fn vector(op: &Operand, c: &Context) -> Option<(String, u16)> {
    let Arg::Reg { name } = &op.arg else {
        return None;
    };
    if c.x86() {
        let n = name.strip_prefix("xmm")?.parse::<u8>().ok()?;
        return (n < 16).then(|| (name.clone(), 128));
    }
    if !c.arch.starts_with("arm64") {
        return None;
    }
    let (prefix, digits) = name.split_at_checked(1)?;
    let n = digits.parse::<u8>().ok()?;
    let width = match prefix {
        "b" => 8,
        "h" => 16,
        "s" => 32,
        "d" => 64,
        "q" | "v" => 128,
        _ => return None,
    };
    (n < 32).then(|| (format!("v{n}"), width))
}

fn value(op: &Operand, bits: u16, i: &Instruction, c: &Context) -> Option<Expr> {
    if let Some((r, w)) = vector(op, c) {
        if bits > w {
            return None;
        }
        Some(Expr::reg(&r, 128).cast(bits))
    } else {
        c.val(op, bits, i)
    }
}

fn destination(op: &Operand, value: Expr, i: &Instruction, c: &Context) -> Option<Node> {
    let (kind, reg, expr) = if let Some((root, _)) = vector(op, c) {
        ("assign", root, value.cast(128))
    } else if let Arg::Reg { name } = &op.arg {
        let (root, w) = c.alias(name)?;
        if w != value.bits || root == "xzr" {
            return None;
        }
        ("assign", root.clone(), c.register_write(&root, op, value))
    } else if matches!(op.arg, Arg::Mem { .. }) {
        (
            "store",
            "memory".into(),
            Expr::op(
                "store",
                0,
                vec![Expr::reg("memory", 0), c.addr(&op.arg, i)?, value],
            ),
        )
    } else {
        return None;
    };
    Some(raw_node(i, 0, kind, Some(reg), expr))
}

fn packed(m: &str) -> Option<(&'static str, u16)> {
    let (family, last) = m.split_at_checked(m.len().checked_sub(1)?)?;
    let op = match family {
        "padd" => "packed_add",
        "psub" => "packed_sub",
        _ => return None,
    };
    Some((
        op,
        match last {
            "b" => 8,
            "w" => 16,
            "d" => 32,
            "q" => 64,
            _ => return None,
        },
    ))
}

pub(super) fn lift(i: &Instruction, c: &Context) -> Option<Vec<Node>> {
    let m = i.mnemonic.as_str();
    if i.flow != Flow::Next
        || i.modified
        || i.relocation.is_some()
        || i.operands
            .iter()
            .any(|o| o.modified && o.arrangement.is_none())
    {
        return None;
    }
    let (dst, src) = (i.operands.first()?, i.operands.get(1)?);
    if !i.operands.iter().any(|o| vector(o, c).is_some()) {
        return None;
    }
    if c.arch.starts_with("arm64")
        && m == "mov"
        && i.operands.len() == 2
        && dst.arrangement == Some([16, 8])
        && src.arrangement == dst.arrangement
    {
        return Some(vec![destination(dst, value(src, 128, i, c)?, i, c)?]);
    }
    if let Some([lanes, lane]) = dst.arrangement {
        if !c.arch.starts_with("arm64")
            || !matches!(m, "add" | "sub")
            || i.operands.len() != 3
            || !i.operands.iter().all(|o| o.arrangement == dst.arrangement)
        {
            return None;
        }
        let width = u16::from(lanes) * u16::from(lane);
        let v = Expr::op(
            &format!("packed_{m}_i{lane}"),
            width,
            vec![
                value(src, width, i, c)?,
                value(&i.operands[2], width, i, c)?,
            ],
        );
        return Some(vec![destination(dst, v, i, c)?]);
    }
    if i.operands.iter().any(|op| op.modified) {
        return None;
    }
    if c.x86() && i.operands.len() == 2 {
        let packed_input = || -> Option<Expr> {
            if matches!(src.arg, Arg::Mem { .. }) && m != "movdqu" {
                Some(Expr::op(
                    "load_aligned",
                    128,
                    vec![
                        Expr::reg("memory", 0),
                        c.addr(&src.arg, i)?,
                        Expr::c(16, c.bits),
                    ],
                ))
            } else {
                value(src, 128, i, c)
            }
        };
        if let Some((op, lane)) = packed(m) {
            let (root, _) = vector(dst, c)?;
            let v = Expr::op(
                &format!("{op}_i{lane}"),
                128,
                vec![Expr::reg(&root, 128), packed_input()?],
            );
            return Some(vec![destination(dst, v, i, c)?]);
        }
        if matches!(m, "pxor" | "pand" | "por" | "movdqu") {
            let v = packed_input()?;
            let v = if m == "movdqu" {
                v
            } else {
                Expr::op(m, 128, vec![value(dst, 128, i, c)?, v])
            };
            return Some(vec![destination(dst, v, i, c)?]);
        }
        if matches!(m, "movd" | "movq" | "movss" | "movsd") {
            let w = if matches!(m, "movd" | "movss") {
                32
            } else {
                64
            };
            let mut v = value(src, w, i, c)?;
            if matches!(m, "movss" | "movsd")
                && let (Some((r, _)), Some(_)) = (vector(dst, c), vector(src, c))
            {
                v = Expr::op("insert_low", 128, vec![Expr::reg(&r, 128), v]);
            }
            return Some(vec![destination(dst, v, i, c)?]);
        }
    }
    if c.arch.starts_with("arm64")
        && m == "fmov"
        && i.operands.len() == 2
        && dst.width == src.width
        && matches!(dst.width, 32 | 64)
        && matches!(src.arg, Arg::Reg { .. })
    {
        return Some(vec![destination(dst, value(src, dst.width, i, c)?, i, c)?]);
    }
    let (root, w) = vector(dst, c)?;
    if c.arch.starts_with("arm64")
        && i.operands.len() == 2
        && matches!(w, 32 | 64)
        && matches!(src.width, 32 | 64)
        && matches!(src.arg, Arg::Reg { .. })
        && (m == "scvtf" || (m == "fcvt" && vector(src, c).is_some() && src.width != w))
    {
        let op = if m == "fcvt" { "fcvt" } else { "scvtf" };
        let event = Expr::op(
            &format!("aarch64_{op}_f{w}"),
            0,
            vec![
                Expr::reg("fpcr", 32),
                Expr::reg("fpsr", 32),
                value(src, src.width, i, c)?,
            ],
        );
        let merged = Expr::reg(&root, 128);
        return Some(fp_nodes(i, root, w, event, Some(merged), "fpsr"));
    }
    let (operation, width, left, right, control, status) = if c.x86() && i.operands.len() == 2 {
        let w = if m.ends_with("ss") {
            32
        } else if m.ends_with("sd") {
            64
        } else {
            return None;
        };
        (m.get(..m.len() - 2)?, w, dst, src, "mxcsr", "mxcsr")
    } else if c.arch.starts_with("arm64") && i.operands.len() == 3 && matches!(w, 32 | 64) {
        (m.strip_prefix('f')?, w, src, &i.operands[2], "fpcr", "fpsr")
    } else {
        return None;
    };
    if !matches!(operation, "add" | "sub" | "mul" | "div") {
        return None;
    }
    let input = vec![
        Expr::reg(control, 32),
        Expr::reg(status, 32),
        value(left, width, i, c)?,
        value(right, width, i, c)?,
    ];
    let family = if c.x86() { "sse" } else { "aarch64" };
    let event = Expr::op(&format!("{family}_{operation}_f{width}"), 0, input);
    let merge = if c.x86() {
        None
    } else {
        Some(Expr::reg(&vector(left, c)?.0, 128))
    };
    Some(fp_nodes(i, root, width, event, merge, status))
}

fn fp_nodes(
    i: &Instruction,
    root: String,
    width: u16,
    event: Expr,
    merge: Option<Expr>,
    status: &str,
) -> Vec<Node> {
    // A single architectural FP operation observes rounding control and may raise an
    // exception. Both its numeric bits and status flags derive from that same event.
    let result = Expr::op("fp_result", width, vec![Expr::reg("fp_event", 0)]);
    let result = if let Some(upper) = merge {
        Expr::op(
            "arm_scalar_fp_write",
            128,
            vec![Expr::reg("fpcr", 32), upper, result],
        )
    } else {
        Expr::op("insert_low", 128, vec![Expr::reg(&root, 128), result])
    };
    vec![
        raw_node(i, 0, "fp_eval", Some("fp_event".into()), event),
        raw_node(i, 1, "assign", Some(root), result),
        raw_node(
            i,
            2,
            "fp_status",
            Some(status.into()),
            Expr::op("fp_status", 32, vec![Expr::reg("fp_event", 0)]),
        ),
    ]
}
