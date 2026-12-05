#[cfg(feature = "legacy-capstone")]
mod legacy;
#[cfg(not(feature = "legacy-capstone"))]
mod native_modes;
mod opstone;
use crate::{Result, image::Image};
use serde::{Deserialize, Serialize};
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
    /// A64 CSEL condition encoding, independent of instruction predication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub select_condition: Option<u8>,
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
/// Construct the built-in instruction decoder for a Veyra architecture name.
pub fn builtin(arch: &str, big: bool) -> Result<Box<dyn Decoder>> {
    match arch {
        "arm64" | "arm64e" => Ok(Box::new(opstone::new(arch, big))),
        #[cfg(feature = "legacy-capstone")]
        "arm32" | "thumb" | "x86" | "x86-64" => {
            Ok(Box::new(legacy::LegacyDecoder::new(arch, big)?))
        }
        #[cfg(not(feature = "legacy-capstone"))]
        "arm32" | "thumb" | "x86" | "x86-64" => native_modes::new(arch, big),
        _ => Err(format!("no built-in decoder for {arch} in this build").into()),
    }
}

/// Compatibility constructor for callers of the original decoder API.
#[deprecated(note = "use decode::builtin to select the architecture backend")]
pub struct Capstone(Box<dyn Decoder>);
#[allow(deprecated)]
impl Capstone {
    pub fn new(arch: &str, big: bool) -> Result<Self> {
        builtin(arch, big).map(Self)
    }
}
#[allow(deprecated)]
impl Decoder for Capstone {
    fn decode(&mut self, bytes: &[u8], address: u64) -> Option<Instruction> {
        self.0.decode(bytes, address)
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
    if matches!(image.header.arch.as_str(), "arm32" | "thumb") {
        Ok(Box::new(crate::arm::ImageDecoder::open(
            image,
            entry,
            Some(builtin),
            Some(builtin),
        )?))
    } else {
        builtin(&image.header.arch, image.code_big_endian)
    }
}
