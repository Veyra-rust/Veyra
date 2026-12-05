use super::{Arg, Decoder, Flow, Instruction, Operand};
use crate::Result;
use std::{
    ffi::{CStr, CString, c_char, c_void},
    mem::MaybeUninit,
    ptr::NonNull,
};

#[repr(C)]
struct RawOperand {
    imm: i64,
    scale: i32,
    width: u16,
    kind: u8,
    access: u8,
    modified: u8,
    reg: [c_char; 24],
    base: [c_char; 24],
    index: [c_char; 24],
    segment: [c_char; 24],
}
#[repr(C)]
struct RawInstruction {
    address: u64,
    target: u64,
    size: u8,
    flow: u8,
    has_target: u8,
    count: u8,
    modified: u8,
    flags_written: u8,
    arm_cc: u8,
    mnemonic: [c_char; 40],
    arguments: [c_char; 192],
    operands: [RawOperand; 8],
}
unsafe extern "C" {
    fn rea_decoder_open(arch: *const c_char, big: i32) -> *mut c_void;
    fn rea_decoder_close(d: *mut c_void);
    fn rea_decode(
        d: *mut c_void,
        bytes: *const u8,
        len: usize,
        address: u64,
        out: *mut RawInstruction,
    ) -> i32;
}
pub(super) struct LegacyDecoder(NonNull<c_void>);
impl Drop for LegacyDecoder {
    fn drop(&mut self) {
        unsafe { rea_decoder_close(self.0.as_ptr()) }
    }
}
impl LegacyDecoder {
    pub fn new(arch: &str, big: bool) -> Result<Self> {
        let a = CString::new(arch)?;
        NonNull::new(unsafe { rea_decoder_open(a.as_ptr(), i32::from(big)) })
            .map(Self)
            .ok_or_else(|| format!("decoder unavailable for {arch}").into())
    }
}
fn string(buf: &[c_char]) -> String {
    // The C adapter zero-initializes its record and uses bounded snprintf for each field.
    unsafe { CStr::from_ptr(buf.as_ptr()) }
        .to_string_lossy()
        .into_owned()
}
impl Decoder for LegacyDecoder {
    fn decode(&mut self, bytes: &[u8], address: u64) -> Option<Instruction> {
        let mut out = MaybeUninit::uninit();
        if unsafe {
            rea_decode(
                self.0.as_ptr(),
                bytes.as_ptr(),
                bytes.len(),
                address,
                out.as_mut_ptr(),
            )
        } == 0
        {
            return None;
        }
        let r = unsafe { out.assume_init() };
        address.checked_add(r.size as u64)?;
        let operands = r
            .operands
            .get(..r.count as usize)?
            .iter()
            .map(|p| Operand {
                width: p.width,
                access: p.access,
                modified: p.modified != 0,
                arrangement: None,
                transform: None,
                arg: match p.kind {
                    1 => Arg::Reg {
                        name: string(&p.reg),
                    },
                    2 => Arg::Imm { value: p.imm },
                    3 => Arg::Mem {
                        base: string(&p.base),
                        index: string(&p.index),
                        index_extend: None,
                        scale: p.scale,
                        displacement: p.imm,
                        segment: string(&p.segment),
                    },
                    _ => Arg::Other,
                },
            })
            .collect();
        Some(Instruction {
            address: r.address,
            size: r.size,
            arm_mode: None,
            predicate: crate::arm::Condition::decode(r.arm_cc),
            select_condition: None,
            mnemonic: string(&r.mnemonic),
            arguments: string(&r.arguments),
            operands,
            flow: match r.flow {
                0 => Flow::Next,
                1 => Flow::Jump,
                2 => Flow::Conditional,
                3 => Flow::Call,
                4 => Flow::Return,
                _ => Flow::Stop,
            },
            target: (r.has_target != 0).then_some(r.target),
            relocation: None,
            modified: r.modified != 0,
            writes_flags: r.flags_written != 0,
            writeback: 0,
        })
    }
}
