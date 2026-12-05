use crate::{Result, image::Image};
use serde::{Deserialize, Serialize};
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
    lanes: u8,
    lane_bits: u8,
    index_extend: u8,
    reg_extend: u8,
    reg_shift: u8,
    shift_amount: u8,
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
    writeback: u8,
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
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Flow {
    Next,
    Jump,
    Conditional,
    Call,
    Return,
    Stop,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RegisterExtension {
    Uxtw,
    Sxtw,
    Sxtx,
    Uxtx,
    Uxtb,
    Sxtb,
    Uxth,
    Sxth,
}
pub type IndexExtension = RegisterExtension;

impl RegisterExtension {
    fn decode(raw: u8) -> Option<Self> {
        Some(match raw {
            1 => Self::Uxtw,
            2 => Self::Sxtw,
            3 => Self::Sxtx,
            4 => Self::Uxtx,
            5 => Self::Uxtb,
            6 => Self::Sxtb,
            7 => Self::Uxth,
            8 => Self::Sxth,
            _ => return None,
        })
    }
    pub(crate) fn bits(self) -> u16 {
        match self {
            Self::Uxtb | Self::Sxtb => 8,
            Self::Uxth | Self::Sxth => 16,
            Self::Uxtw | Self::Sxtw => 32,
            Self::Uxtx | Self::Sxtx => 64,
        }
    }
    pub(crate) fn signed(self) -> bool {
        matches!(self, Self::Sxtb | Self::Sxth | Self::Sxtw | Self::Sxtx)
    }
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Shift {
    Lsl,
    Lsr,
    Asr,
    Ror,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct RegisterTransform {
    pub extend: Option<RegisterExtension>,
    pub shift: Option<Shift>,
    pub amount: u8,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Arg {
    Reg {
        name: String,
    },
    Imm {
        value: i64,
    },
    Mem {
        base: String,
        index: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        index_extend: Option<IndexExtension>,
        scale: i32,
        displacement: i64,
        segment: String,
    },
    Other,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Operand {
    #[serde(flatten)]
    pub arg: Arg,
    pub width: u16,
    pub access: u8,
    pub modified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arrangement: Option<[u8; 2]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transform: Option<RegisterTransform>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Instruction {
    pub address: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arm_mode: Option<crate::arm::Mode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predicate: Option<crate::arm::Condition>,
    pub size: u8,
    pub mnemonic: String,
    pub arguments: String,
    pub operands: Vec<Operand>,
    pub flow: Flow,
    pub target: Option<u64>,
    pub relocation: Option<String>,
    pub modified: bool,
    pub writes_flags: bool,
    pub writeback: u8,
}
impl Instruction {
    pub(crate) fn arm_opcode(&self) -> &str {
        let op = self.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
        match self.predicate {
            Some(cond) => op.strip_suffix(cond.suffix()).unwrap_or(op),
            None => op,
        }
    }
    pub fn target_mode(&self) -> Option<crate::arm::Mode> {
        use crate::arm::Mode;
        self.target?;
        let mode = self.arm_mode?;
        match self.arm_opcode() {
            "blx" => Some(if mode == Mode::Arm {
                Mode::Thumb
            } else {
                Mode::Arm
            }),
            "bx" => Some(Mode::Arm), // Only BX PC currently has a resolved register target.
            _ => Some(mode),
        }
    }
    pub(crate) fn conditional_return(&self) -> bool {
        self.predicate.is_some()
            && self.arm_opcode() == "bx"
            && matches!(self.operands.as_slice(), [op] if matches!(&op.arg,Arg::Reg{name} if name=="lr"))
    }
    pub fn end(&self) -> u64 {
        self.address + self.size as u64
    }
}
pub trait Decoder {
    /// Supply instruction-set state from the incoming control-flow edge, when known.
    fn arm_mode_at(&mut self, _mode: Option<crate::arm::Mode>) {}
    fn decode(&mut self, bytes: &[u8], address: u64) -> Option<Instruction>;
}
pub struct Capstone(NonNull<c_void>);
impl Drop for Capstone {
    fn drop(&mut self) {
        unsafe { rea_decoder_close(self.0.as_ptr()) }
    }
}
impl Capstone {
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
impl Decoder for Capstone {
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
                arrangement: (p.lanes != 0).then_some([p.lanes, p.lane_bits]),
                transform: (p.reg_shift != 0 || p.reg_extend != 0).then(|| RegisterTransform {
                    extend: RegisterExtension::decode(p.reg_extend),
                    shift: match p.reg_shift {
                        1 => Some(Shift::Lsl),
                        2 => Some(Shift::Lsr),
                        3 => Some(Shift::Asr),
                        4 => Some(Shift::Ror),
                        _ => None,
                    },
                    amount: p.shift_amount,
                }),
                arg: match p.kind {
                    1 => Arg::Reg {
                        name: string(&p.reg),
                    },
                    2 => Arg::Imm { value: p.imm },
                    3 => Arg::Mem {
                        base: string(&p.base),
                        index: string(&p.index),
                        index_extend: RegisterExtension::decode(p.index_extend),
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
            writeback: r.writeback,
        })
    }
}
pub fn at(d: &mut dyn Decoder, image: &Image, address: u64) -> Option<Instruction> {
    let (_, bytes) = image.code(address)?;
    from_bytes(d, image, address, bytes)
}
pub(crate) fn from_bytes(
    d: &mut dyn Decoder,
    image: &Image,
    address: u64,
    bytes: &[u8],
) -> Option<Instruction> {
    let mut ins = d.decode(bytes, address)?;
    if ins.address != address || ins.size == 0 || usize::from(ins.size) > bytes.len() {
        return None;
    }
    if let Some((_, records)) = image.relocations.range(address..ins.end()).next() {
        ins.relocation = Some(
            records
                .iter()
                .map(|r| r.target.as_str())
                .collect::<Vec<_>>()
                .join(", "),
        );
        // Encoded immediates are link-time placeholders. Even local symbol values can carry addends.
        ins.target = None;
    }
    Some(ins)
}
pub fn architecture(image: &Image, entry: u64) -> &str {
    image
        .arm_region(entry)
        .and_then(|r| r.mode.arch())
        .unwrap_or(&image.header.arch)
}
pub(crate) fn native_for_image(image: &Image, entry: u64) -> Result<Box<dyn Decoder + '_>> {
    fn native(arch: &str, big: bool) -> Result<Box<dyn Decoder>> {
        Ok(Box::new(Capstone::new(arch, big)?))
    }
    if matches!(image.header.arch.as_str(), "arm32" | "thumb") {
        Ok(Box::new(crate::arm::ImageDecoder::open(
            image,
            entry,
            Some(native),
            Some(native),
        )?))
    } else {
        native(&image.header.arch, image.code_big_endian)
    }
}
