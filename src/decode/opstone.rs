//! Adapt Opstone's structured AArch64 detail to the shared analysis model.
use super::{
    Arg, Decoder, Flow, Instruction, Operand, RegisterExtension, RegisterTransform, Shift,
};
use opstone::Backend;
use opstone::aarch64::{AArch64, Endian, InstructionId as Id, OperandValue, Register};

pub(super) fn new(arch: &str, big: bool) -> AArch64 {
    AArch64 {
        endian: if big { Endian::Big } else { Endian::Little },
        apple_proprietary: arch == "arm64e",
        ..Default::default()
    }
}

fn extension(id: u8) -> Option<RegisterExtension> {
    use RegisterExtension::*;
    [Uxtb, Uxth, Uxtw, Uxtx, Sxtb, Sxth, Sxtw, Sxtx]
        .get(usize::from(id.checked_sub(1)?))
        .copied()
}

fn transform(op: &opstone::aarch64::Operand) -> Option<RegisterTransform> {
    if op.arrangement != 0 || op.lane.is_some() || op.list_member {
        return None;
    }
    let (shift, amount) = match op.shift {
        None | Some((1, 0)) => (None, 0),
        Some((id, n @ 0..=63)) => (
            Some(match id {
                1 => Shift::Lsl,
                3 => Shift::Lsr,
                4 => Shift::Asr,
                5 => Shift::Ror,
                _ => return None,
            }),
            n as u8,
        ),
        _ => return None,
    };
    let extend = match op.extender {
        Some(id) => Some(extension(id)?),
        None => None,
    };
    (shift.is_some() || extend.is_some()).then_some(RegisterTransform {
        shift,
        amount,
        extend,
    })
}

fn width(name: &str) -> u16 {
    match name {
        "sp" | "fp" | "lr" | "xzr" => 64,
        "wsp" | "wzr" => 32,
        _ => match name.as_bytes().split_first() {
            Some((bank, suffix)) if !suffix.is_empty() && suffix.iter().all(u8::is_ascii_digit) => {
                match bank {
                    b'x' | b'd' => 64,
                    b'w' | b's' => 32,
                    b'q' | b'v' => 128,
                    b'h' => 16,
                    b'b' => 8,
                    _ => 0,
                }
            }
            _ => 0,
        },
    }
}

fn operand(op: &opstone::aarch64::Operand) -> Operand {
    let decorated = op.arrangement != 0 || op.lane.is_some() || op.list_member;
    let mut modified =
        decorated || !matches!(op.shift, None | Some((1, 0))) || op.extender.is_some();
    let mut bits = 0;
    let mut reg_transform = None;
    let mut arrangement = None;
    let arg = match op.value {
        OperandValue::Register(reg) => {
            let mut name = reg.name().unwrap_or("").to_owned();
            if op.vector_register
                && let Some(number) = name.strip_prefix('q')
            {
                name = format!("v{number}");
            }
            bits = width(&name);
            reg_transform = transform(op);
            if op.lane.is_none() && !op.list_member && op.shift.is_none() && op.extender.is_none() {
                let shape = op.arrangement.to_be_bytes();
                if matches!(shape, [16 | 8, 8] | [8 | 4, 16] | [4 | 2, 32] | [2, 64]) {
                    arrangement = Some(shape);
                }
            }
            Arg::Reg { name }
        }
        OperandValue::Immediate(value) => {
            reg_transform = transform(op);
            Arg::Imm { value }
        }
        OperandValue::Memory(mem) => {
            let mut scale = 1;
            let mut index_extend = None;
            if mem.index.is_some() && !decorated {
                let ext = op.extender.and_then(extension);
                if (op.extender.is_none()
                    || matches!(
                        ext,
                        Some(
                            RegisterExtension::Uxtw
                                | RegisterExtension::Sxtw
                                | RegisterExtension::Uxtx
                                | RegisterExtension::Sxtx
                        )
                    ))
                    && let (1, n @ 0..=4) = op.shift.unwrap_or((1, 0))
                {
                    scale = 1 << n;
                    index_extend = ext;
                    modified = false;
                }
            }
            Arg::Mem {
                base: mem.base.and_then(Register::name).unwrap_or("").into(),
                index: mem.index.and_then(Register::name).unwrap_or("").into(),
                scale,
                index_extend,
                displacement: mem.displacement,
                segment: String::new(),
            }
        }
        _ => Arg::Other,
    };
    Operand {
        arg,
        width: bits,
        access: op.access.0,
        modified,
        arrangement,
        transform: reg_transform,
    }
}

impl Decoder for AArch64 {
    fn decode(&mut self, bytes: &[u8], address: u64) -> Option<Instruction> {
        address.checked_add(4)?;
        let decoded = self.decode_one(bytes, address).ok()?;
        if decoded.soft_fail {
            return None;
        }
        let (flow, direct) = match decoded.id {
            Id::BL => (Flow::Call, true),
            Id::BLR | Id::BLRAA | Id::BLRAB | Id::BLRAAZ | Id::BLRABZ => (Flow::Call, false),
            Id::RET | Id::RETAA | Id::RETAB | Id::RETAASPPC | Id::RETABSPPC => {
                (Flow::Return, false)
            }
            Id::BRK | Id::HLT | Id::UDF | Id::DRPS | Id::ERET | Id::ERETAA | Id::ERETAB => {
                (Flow::Stop, false)
            }
            Id::B if decoded.condition.is_none() => (Flow::Jump, true),
            Id::B | Id::BC | Id::CBZ | Id::CBNZ | Id::TBZ | Id::TBNZ => (Flow::Conditional, true),
            Id::BR | Id::BRAA | Id::BRAB | Id::BRAAZ | Id::BRABZ => (Flow::Jump, false),
            _ => (Flow::Next, false),
        };
        let target = match decoded.operands.last().map(|o| o.value) {
            Some(OperandValue::Immediate(n)) if direct => Some(n as u64),
            _ => None,
        };
        let mut arguments = String::new();
        decoded.write_operands(&mut arguments).ok()?;
        let mut operands: Vec<_> = decoded.operands.iter().map(operand).collect();
        if decoded.word & 0x3b00_0000 == 0x1800_0000
            && let Some(last) = operands.last_mut()
            && let Arg::Mem {
                base,
                index,
                displacement,
                ..
            } = &last.arg
            && base.is_empty()
            && index.is_empty()
        {
            last.arg = Arg::Imm {
                value: *displacement,
            };
        }
        // Opstone exposes tied operands as writeback, including read-modify-write
        // registers. Veyra's writeback field specifically describes an address base.
        let writeback = decoded.writeback
            && decoded
                .operands
                .iter()
                .any(|op| matches!(op.value, OperandValue::Memory(mem) if mem.base.is_some()));
        // Opstone stores the post-index immediate on the memory operand. In
        // Veyra the memory access and the subsequent base update are separate.
        if decoded.post_index
            && let Some(Operand {
                arg:
                    Arg::Mem {
                        displacement,
                        index,
                        ..
                    },
                ..
            }) = operands.last_mut()
            && index.is_empty()
        {
            let value = std::mem::take(displacement);
            operands.push(Operand {
                arg: Arg::Imm { value },
                width: 0,
                access: 1,
                modified: false,
                arrangement: None,
                transform: None,
            });
        }
        Some(Instruction {
            address,
            size: 4,
            arm_mode: None,
            predicate: None,
            select_condition: (decoded.id == Id::CSEL).then_some(((decoded.word >> 12) & 15) as u8),
            mnemonic: decoded.mnemonic().into(),
            arguments,
            operands,
            flow,
            target,
            relocation: None,
            modified: writeback,
            writes_flags: decoded.updates_flags,
            writeback: if decoded.post_index {
                2
            } else {
                u8::from(writeback)
            },
        })
    }
}
