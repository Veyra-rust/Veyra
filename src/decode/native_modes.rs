//! Veyra adapters for Opstone's x86 and AArch32 instruction records.
use super::{Arg, Decoder, Flow, Instruction, Operand};
use crate::{
    Result,
    arm::{Condition, Mode},
};
use ::opstone::{Backend, Endian, StreamState, arm, x86};

pub(super) fn new(arch: &str, big: bool) -> Result<Box<dyn Decoder>> {
    match arch {
        "arm32" | "thumb" => {
            let mode = if arch == "arm32" {
                arm::Mode::Arm
            } else {
                arm::Mode::Thumb
            };
            let endian = if big { Endian::Big } else { Endian::Little };
            Ok(Box::new(ArmAdapter {
                backend: arm::Arm::new(mode, endian),
                state: StreamState::default(),
                next: None,
            }))
        }
        "x86" | "x86-64" if !big => Ok(Box::new(X86Adapter(x86::X86::new(if arch == "x86" {
            x86::Mode::X32
        } else {
            x86::Mode::X64
        })))),
        _ => Err(
            format!("unsupported Opstone architecture/endian combination: {arch}, big={big}")
                .into(),
        ),
    }
}
fn flow(f: ::opstone::Flow) -> Flow {
    match f {
        ::opstone::Flow::Next => Flow::Next,
        ::opstone::Flow::Conditional => Flow::Conditional,
        ::opstone::Flow::Jump => Flow::Jump,
        ::opstone::Flow::Call => Flow::Call,
        ::opstone::Flow::Return => Flow::Return,
        ::opstone::Flow::Stop => Flow::Stop,
    }
}
fn operand(arg: Arg, width: u16, access: u8, modified: bool) -> Operand {
    Operand {
        arg,
        width,
        access,
        modified,
        arrangement: None,
        transform: None,
    }
}
struct X86Adapter(x86::X86);
impl Decoder for X86Adapter {
    fn decode(&mut self, bytes: &[u8], address: u64) -> Option<Instruction> {
        let i = self.0.decode_one(bytes, address).ok()?;
        address.checked_add(u64::from(i.size))?;
        let name = |r: x86::Register| r.name_in(self.0.mode).unwrap_or("").to_owned();
        let mut arguments = String::new();
        i.write_operands(&mut arguments).ok()?;
        let operands = i
            .operands
            .iter()
            .map(|o| {
                let arg = match o.value {
                    x86::OperandValue::Register(r) => Arg::Reg { name: name(r) },
                    x86::OperandValue::Immediate(value) => Arg::Imm { value },
                    x86::OperandValue::Memory(m) => Arg::Mem {
                        base: m.base.map(name).unwrap_or_default(),
                        index: m.index.map(name).unwrap_or_default(),
                        index_extend: None,
                        scale: i32::from(m.scale),
                        displacement: m.displacement,
                        segment: m.segment.map(name).unwrap_or_default(),
                    },
                };
                operand(arg, o.width, o.access.0, false)
            })
            .collect();
        let normal = if self.0.mode == x86::Mode::X32 {
            32
        } else {
            64
        };
        let modified = i.address_size != normal || i.locked || i.mnemonic().contains(' ');
        Some(Instruction {
            address,
            size: i.size,
            arm_mode: None,
            predicate: None,
            select_condition: None,
            mnemonic: i.mnemonic().into(),
            arguments,
            operands,
            flow: flow(i.flow),
            target: i.target,
            relocation: None,
            modified,
            writes_flags: i.updates_flags,
            writeback: 0,
        })
    }
}
struct ArmAdapter {
    backend: arm::Arm,
    state: StreamState,
    next: Option<u64>,
}
fn arm_name(r: arm::Register) -> String {
    r.asm_name().unwrap_or("").into()
}
fn arm_register(r: arm::Register, access: u8, modified: bool) -> Operand {
    use arm::Register as R;
    let width = if (R::D0.0..=R::D31.0).contains(&r.0) {
        64
    } else if (R::Q0.0..=R::Q15.0).contains(&r.0) {
        128
    } else {
        32
    };
    operand(Arg::Reg { name: arm_name(r) }, width, access, modified)
}
impl Decoder for ArmAdapter {
    fn decode(&mut self, bytes: &[u8], address: u64) -> Option<Instruction> {
        if self.next != Some(address) {
            self.state = StreamState::default();
        }
        self.next = None;
        let i = self
            .backend
            .decode_with_state(bytes, address, &mut self.state)
            .ok()?;
        self.next = Some(address.checked_add(u64::from(i.size))?);
        let mode = match self.backend.mode {
            arm::Mode::Arm => Mode::Arm,
            arm::Mode::Thumb => Mode::Thumb,
        };
        let mut arguments = String::new();
        i.write_operands(&mut arguments).ok()?;
        let mut operands = Vec::new();
        for o in &i.operands {
            let mut modified = o.shift.is_some();
            let access = o.access.0;
            let arg = match o.value {
                arm::OperandValue::Register(r) => {
                    operands.push(arm_register(r, access, modified));
                    continue;
                }
                arm::OperandValue::Immediate(value) => Arg::Imm { value },
                arm::OperandValue::RegisterList(mask) => {
                    const GPR: [&str; 16] = [
                        "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11",
                        "r12", "sp", "lr", "pc",
                    ];
                    for (bit, r) in GPR.iter().enumerate() {
                        if mask & (1 << bit) != 0 {
                            operands.push(operand(
                                Arg::Reg { name: (*r).into() },
                                32,
                                access,
                                false,
                            ));
                        }
                    }
                    continue;
                }
                arm::OperandValue::VectorList {
                    first,
                    count,
                    stride,
                    ..
                } => {
                    for n in 0..count {
                        let r = i.vector_register(first, stride, n);
                        operands.push(arm_register(r, access, true));
                    }
                    continue;
                }
                arm::OperandValue::Memory(m) => {
                    modified |= m.shift.is_some() || m.subtract;
                    Arg::Mem {
                        base: arm_name(m.base),
                        index: m.index.map(arm_name).unwrap_or_default(),
                        index_extend: None,
                        scale: if m.subtract { -1 } else { 1 },
                        displacement: i64::from(m.displacement),
                        segment: String::new(),
                    }
                }
                _ => Arg::Other,
            };
            operands.push(operand(arg, 0, access, modified));
        }
        use Condition::*;
        // IT describes the predicate of subsequent instructions. Veyra stores only the predicate for executing the current instruction here.
        let predicate = i
            .condition
            .filter(|_| i.id != arm::InstructionId::IT)
            .and_then(|c| {
                [Eq, Ne, Hs, Lo, Mi, Pl, Vs, Vc, Hi, Ls, Ge, Lt, Gt, Le]
                    .get(usize::from(c))
                    .copied()
            });
        // Veyra's generic modifier flags address writeback. Opstone also sets
        // writeback for tied ALU operands and implicit stack updates. PUSH/POP
        // have just a register list, whereas LDM/STM expose their base first.
        let explicit_base = i
            .operands
            .iter()
            .any(|o| matches!(o.value, arm::OperandValue::Memory(_)))
            || matches!(
                i.operands.as_slice(),
                [
                    arm::Operand {
                        value: arm::OperandValue::Register(_),
                        ..
                    },
                    arm::Operand {
                        value: arm::OperandValue::RegisterList(_),
                        ..
                    },
                ]
            );
        Some(Instruction {
            address,
            size: i.size,
            arm_mode: Some(mode),
            predicate,
            select_condition: None,
            mnemonic: i.mnemonic().into(),
            arguments,
            modified: i.writeback && explicit_base,
            operands,
            flow: flow(i.flow),
            target: i.target,
            relocation: None,
            writes_flags: i.updates_flags,
            writeback: 0,
        })
    }
}
