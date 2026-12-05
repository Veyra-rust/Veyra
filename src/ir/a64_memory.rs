//! Ordinary A64 memory transfers on the successful execution path.
use super::{Context, Expr, Node, raw_node, vector};
use crate::decode::{Arg, Flow, Instruction, Operand};

pub(super) struct Transfer {
    load: bool,
    signed: bool,
    pair: bool,
    width: Option<u16>,
    literal: bool,
}

impl Transfer {
    pub fn decode(m: &str) -> Option<Self> {
        let (load, signed, pair, width) = match m {
            "ldr" | "ldur" => (true, false, false, None),
            "str" | "stur" => (false, false, false, None),
            "ldrb" | "ldurb" => (true, false, false, Some(8)),
            "ldrh" | "ldurh" => (true, false, false, Some(16)),
            "ldrsb" | "ldursb" => (true, true, false, Some(8)),
            "ldrsh" | "ldursh" => (true, true, false, Some(16)),
            "ldrsw" | "ldursw" => (true, true, false, Some(32)),
            "strb" | "sturb" => (false, false, false, Some(8)),
            "strh" | "sturh" => (false, false, false, Some(16)),
            "ldp" | "ldnp" => (true, false, true, None),
            "stp" | "stnp" => (false, false, true, None),
            "ldpsw" => (true, true, true, Some(32)),
            _ => return None,
        };
        Some(Self {
            load,
            signed,
            pair,
            width,
            literal: matches!(m, "ldr" | "ldrsw"),
        })
    }

    pub fn lift(&self, i: &Instruction, c: &Context) -> Option<Vec<Node>> {
        if i.flow != Flow::Next
            || i.relocation.is_some()
            || i.operands.iter().any(|o| o.modified)
            || i.modified != (i.writeback != 0)
        {
            return None;
        }
        let count = if self.pair { 2 } else { 1 };
        let (regs, rest) = i.operands.split_at_checked(count)?;
        let (address, update) = match rest {
            [
                Operand {
                    arg: Arg::Imm { value },
                    ..
                },
            ] if self.literal && i.writeback == 0 => (Expr::c(*value as u64, 64), None),
            [mem, post @ ..] => {
                let Arg::Mem {
                    base,
                    index,
                    displacement,
                    ..
                } = &mem.arg
                else {
                    return None;
                };
                let address = c.addr(&mem.arg, i)?;
                let next = match (i.writeback, post) {
                    (0, []) => None,
                    (1, []) if index.is_empty() => Some(address.clone()),
                    (
                        2,
                        [
                            Operand {
                                arg: Arg::Imm { value },
                                ..
                            },
                        ],
                    ) if index.is_empty() && *displacement == 0 => {
                        Some(add(address.clone(), *value))
                    }
                    _ => return None,
                };
                (address, next.map(|value| (base, value)))
            }
            _ => return None,
        };
        let mut out = vec![];
        // A load may replace its own base register in an offset-only pair.
        // Capture the effective address before either destination changes.
        let address = if self.pair && self.load {
            out.push(raw_node(
                i,
                0,
                "assign",
                Some("transfer_address".into()),
                address,
            ));
            Expr::reg("transfer_address", 64)
        } else {
            address
        };
        let mut first = None;
        for (n, reg) in regs.iter().enumerate() {
            let Arg::Reg { name } = &reg.arg else {
                return None;
            };
            let (root, width, backing) = if let Some((r, w)) = c.alias(name) {
                (r, w, 64)
            } else {
                let (r, w) = vector::vector(reg, c)?;
                (r, w, 128)
            };
            if update
                .as_ref()
                .is_some_and(|(base, _)| c.alias(base).is_some_and(|(r, _)| r == root))
                || first
                    .as_ref()
                    .is_some_and(|(r, w)| *w != width || (self.load && *r == root))
            {
                return None;
            }
            let size = self.width.unwrap_or(width);
            let ptr = if n == 0 {
                address.clone()
            } else {
                add(address.clone(), i64::from(size / 8))
            };
            let memory = Expr::reg("memory", 0);
            let (kind, dest, expr) = if self.load {
                let read = Expr::op("load", size, vec![memory, ptr]);
                if root == "xzr" {
                    ("read", None, read)
                } else {
                    let value = if self.signed {
                        Expr::op("sext", width, vec![read])
                    } else {
                        read.cast(width)
                    };
                    ("assign", Some(root.clone()), value.cast(backing))
                }
            } else {
                let value = if root == "xzr" {
                    Expr::c(0, size)
                } else {
                    Expr::reg(&root, backing).cast(size)
                };
                (
                    "store",
                    Some("memory".into()),
                    Expr::op("store", 0, vec![memory, ptr, value]),
                )
            };
            out.push(raw_node(i, out.len(), kind, dest, expr));
            if n == 0 {
                first = Some((root, width));
            }
        }
        if let Some((base, value)) = update {
            out.push(raw_node(
                i,
                out.len(),
                "assign",
                Some(c.alias(base)?.0),
                value,
            ));
        }
        Some(out)
    }
}

fn add(base: Expr, bytes: i64) -> Expr {
    Expr::op("add", 64, vec![base, Expr::c(bytes as u64, 64)])
}
