//! Track the guarded selector, table read and address arithmetic in one straight-line dispatch.
use super::{Dispatch, TableEncoding, clean, reg};
use crate::decode::{Arg, Flow, Instruction, RegisterExtension, Shift};
use std::collections::BTreeMap;

#[derive(Clone, Copy)]
enum Value {
    // A comparison of Wn constrains only the low half of Xn until a W-register write.
    Selector { full: bool },
    Constant(u64),
    Entry { table: u64, bytes: u8, signed: bool },
    Target { table: u64, encoding: TableEncoding },
}

fn gpr(r: &str) -> Option<(usize, bool)> {
    match r {
        "fp" => Some((29, true)),
        "lr" => Some((30, true)),
        _ => {
            let (kind, digits) = r.split_at_checked(1)?;
            let n = digits.parse().ok()?;
            (matches!(kind, "x" | "w") && n < 31).then_some((n, kind == "x"))
        }
    }
}

fn narrow(value: Value) -> Option<Value> {
    Some(match value {
        Value::Selector { .. } => Value::Selector { full: true },
        Value::Constant(n) => Value::Constant(u64::from(n as u32)),
        Value::Entry { table, bytes, .. } if bytes <= 4 => Value::Entry {
            table,
            bytes,
            signed: false,
        },
        _ => return None,
    })
}

struct Registers([Option<Value>; 31]);
impl Registers {
    fn read(&self, name: &str) -> Option<Value> {
        let (n, wide) = gpr(name)?;
        let value = self.0[n]?;
        if wide {
            (!matches!(value, Value::Selector { full: false })).then_some(value)
        } else {
            narrow(value)
        }
    }

    fn evaluate(&self, i: &Instruction) -> Option<Value> {
        let ops = &i.operands;
        let operand = |n| self.read(reg(i, n)?);
        match i.mnemonic.as_str() {
            "mov" if ops.len() == 2 && clean(i) => operand(1),
            "adr" | "adrp" if ops.len() == 2 && clean(i) => {
                let Arg::Imm { value } = ops[1].arg else {
                    return None;
                };
                Some(Value::Constant(value as u64))
            }
            "add" if ops.len() == 3 && !ops[0].modified && !ops[1].modified => {
                let Value::Constant(base) = operand(1)? else {
                    return None;
                };
                if let Arg::Imm { value } = ops[2].arg {
                    if ops[2].modified {
                        return None;
                    }
                    return Some(Value::Constant(base.checked_add_signed(value)?));
                }
                let Value::Entry {
                    table,
                    bytes,
                    mut signed,
                } = operand(2)?
                else {
                    return None;
                };
                let mut scale = 1;
                if let Some(t) = ops[2].transform {
                    match t.extend {
                        Some(RegisterExtension::Sxtw) if bytes == 4 => signed = true,
                        Some(RegisterExtension::Uxtw | RegisterExtension::Sxtw) if bytes <= 4 => (),
                        Some(RegisterExtension::Sxtx | RegisterExtension::Uxtx) | None => (),
                        _ => return None,
                    }
                    if !matches!(t.shift, None | Some(Shift::Lsl)) || t.amount > 4 {
                        return None;
                    }
                    scale = 1 << t.amount;
                } else if ops[2].modified {
                    return None;
                }
                Some(Value::Target {
                    table,
                    encoding: TableEncoding {
                        entry_bytes: bytes,
                        signed,
                        scale,
                        relative_base: Some(base),
                    },
                })
            }
            "ldrb" | "ldrh" | "ldr" | "ldrsw" if ops.len() == 2 && clean(i) => {
                let Arg::Mem {
                    base,
                    index,
                    index_extend,
                    scale,
                    displacement: 0,
                    segment,
                } = &ops[1].arg
                else {
                    return None;
                };
                let (_, wide) = gpr(reg(i, 0)?)?;
                let (bytes, signed) = match i.mnemonic.as_str() {
                    "ldrb" => (1, false),
                    "ldrh" => (2, false),
                    "ldrsw" => (4, true),
                    "ldr" if wide => (8, false),
                    _ => (4, false),
                };
                if *scale != i32::from(bytes) || !segment.is_empty() {
                    return None;
                }
                let (_, wide_index) = gpr(index)?;
                if !matches!(
                    (index_extend, wide_index),
                    (
                        Some(RegisterExtension::Uxtw | RegisterExtension::Sxtw),
                        false
                    ) | (
                        None | Some(RegisterExtension::Uxtx | RegisterExtension::Sxtx),
                        true
                    )
                ) {
                    return None;
                }
                let Value::Constant(table) = self.read(base)? else {
                    return None;
                };
                let Value::Selector { .. } = self.read(index)? else {
                    return None;
                };
                Some(Value::Entry {
                    table,
                    bytes,
                    signed,
                })
            }
            _ => None,
        }
    }
}

pub(super) fn dispatch<'a>(
    code: &'a BTreeMap<u64, Instruction>,
    jump: &Instruction,
) -> Option<Dispatch<'a>> {
    let mut sequence = Vec::new();
    let mut next = jump.address;
    let mut before = code.range(..next).rev();
    let guard = loop {
        let (_, i) = before.next()?;
        if i.end() != next || i.modified || i.relocation.is_some() || sequence.len() > 16 {
            return None;
        }
        if i.flow == Flow::Conditional && matches!(i.mnemonic.as_str(), "b.hi" | "b.hs") {
            break i;
        }
        if i.flow != Flow::Next {
            return None;
        }
        sequence.push(i);
        next = i.address;
    };
    let (_, compare) = before.next()?;
    if compare.end() != guard.address
        || compare.mnemonic != "cmp"
        || !clean(compare)
        || compare.operands.len() != 2
    {
        return None;
    }
    let selector = reg(compare, 0)?;
    let (n, full) = gpr(selector)?;
    let mut regs = Registers([None; 31]);
    regs.0[n] = Some(Value::Selector { full });
    for i in sequence.into_iter().rev() {
        if i.mnemonic == "nop" {
            continue;
        }
        if !matches!(
            i.mnemonic.as_str(),
            "mov" | "adr" | "adrp" | "add" | "ldrb" | "ldrh" | "ldr" | "ldrsw"
        ) {
            return None;
        }
        let (n, wide) = gpr(reg(i, 0)?)?;
        let value = regs.evaluate(i);
        regs.0[n] = if wide { value } else { value.and_then(narrow) };
    }
    let (address, encoding) = match regs.read(reg(jump, 0)?)? {
        Value::Target { table, encoding } => (table, encoding),
        Value::Entry {
            table,
            bytes: 8,
            signed: false,
        } => (
            table,
            TableEncoding {
                entry_bytes: 8,
                signed: false,
                scale: 1,
                relative_base: None,
            },
        ),
        _ => return None,
    };
    Some(Dispatch {
        address,
        encoding,
        guard,
        compare,
        selector,
    })
}
