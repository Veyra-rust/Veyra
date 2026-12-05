//! AArch32 instruction-set state and ELF code/data mappings.
use crate::{
    Result,
    decode::{Decoder, Instruction},
    image::Image,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Arm,
    Thumb,
    Data,
    Conflict,
}

impl Mode {
    pub(crate) fn from_arch(arch: &str) -> Option<Self> {
        match arch {
            "arm32" => Some(Self::Arm),
            "thumb" => Some(Self::Thumb),
            _ => None,
        }
    }
    pub fn arch(self) -> Option<&'static str> {
        match self {
            Self::Arm => Some("arm32"),
            Self::Thumb => Some("thumb"),
            _ => None,
        }
    }
    pub(crate) fn mapping(name: &str) -> Option<Self> {
        match name.split('.').next()? {
            "$a" => Some(Self::Arm),
            "$t" => Some(Self::Thumb),
            "$d" => Some(Self::Data),
            _ => None,
        }
    }
}

/// Arm condition names in the order used by cs_arm.cc in Capstone 5.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Condition {
    Eq,
    Ne,
    Hs,
    Lo,
    Mi,
    Pl,
    Vs,
    Vc,
    Hi,
    Ls,
    Ge,
    Lt,
    Gt,
    Le,
}
impl Condition {
    #[cfg(feature = "legacy-capstone")]
    pub(crate) fn decode(raw: u8) -> Option<Self> {
        Self::from_encoding(raw.checked_sub(1)?)
    }
    pub(crate) fn from_encoding(code: u8) -> Option<Self> {
        use Condition::*;
        [Eq, Ne, Hs, Lo, Mi, Pl, Vs, Vc, Hi, Ls, Ge, Lt, Gt, Le]
            .get(usize::from(code))
            .copied()
    }
    pub(crate) fn suffix(self) -> &'static str {
        use Condition::*;
        match self {
            Eq => "eq",
            Ne => "ne",
            Hs => "hs",
            Lo => "lo",
            Mi => "mi",
            Pl => "pl",
            Vs => "vs",
            Vc => "vc",
            Hi => "hi",
            Ls => "ls",
            Ge => "ge",
            Lt => "lt",
            Gt => "gt",
            Le => "le",
        }
    }
    pub(crate) fn test(self) -> &'static str {
        use Condition::*;
        match self {
            Eq => "cc_eq",
            Ne => "cc_ne",
            Hs => "cc_arm_hs",
            Lo => "cc_arm_lo",
            Hi => "cc_arm_hi",
            Ls => "cc_arm_ls",
            Mi => "cc_negative",
            Pl => "cc_nonnegative",
            Vs => "cc_overflow",
            Vc => "cc_no_overflow",
            Ge => "cc_sge",
            Lt => "cc_slt",
            Gt => "cc_sgt",
            Le => "cc_sle",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Region {
    pub start: u64,
    pub end: u64,
    pub mode: Mode,
    pub mapping: bool,
}

/// Section-local starts. Mapping symbols take precedence over inferred function spans.
#[derive(Default)]
pub(crate) struct Markers(BTreeMap<(usize, u64), (Mode, bool)>);
impl Markers {
    pub(crate) fn put(&mut self, section: usize, address: u64, mode: Mode, mapping: bool) {
        self.0
            .entry((section, address))
            .and_modify(|(old, explicit)| {
                if mapping && !*explicit {
                    *old = mode;
                    *explicit = true;
                } else if *explicit == mapping && *old != mode {
                    *old = Mode::Conflict;
                }
            })
            .or_insert((mode, mapping));
    }
    pub(crate) fn regions(self, sections: &[crate::image::Section]) -> Vec<Region> {
        let mut out = Vec::new();
        for s in sections.iter().filter(|s| s.executable) {
            let end = s.address.saturating_add(s.size.min(s.file_size));
            let mut markers = self
                .0
                .range((s.index, s.address)..(s.index, end))
                .peekable();
            let mut declared = None;
            while let Some((&(_, start), &(candidate, explicit))) = markers.next() {
                if explicit {
                    declared = Some(candidate);
                }
                let mode = declared.unwrap_or(candidate);
                let end = markers.peek().map_or(end, |((_, next), _)| *next);
                out.push(Region {
                    start,
                    end,
                    mode,
                    mapping: declared.is_some(),
                });
            }
        }
        out.sort_unstable_by_key(|r| r.start);
        out
    }
}

impl Image {
    pub fn arm_region(&self, address: u64) -> Option<&Region> {
        let i = self
            .arm_regions
            .partition_point(|r| r.start <= address)
            .checked_sub(1)?;
        self.arm_regions.get(i).filter(|r| address < r.end)
    }
}

pub(crate) type Factory = fn(&str, bool) -> Result<Box<dyn Decoder>>;

/// Keep one active instruction-set decoder. A change in mode or decode position
/// starts a fresh decoder so Capstone cannot carry a stale Thumb IT state.
pub(crate) struct ImageDecoder<'a> {
    image: &'a Image,
    arm: Option<Factory>,
    thumb: Option<Factory>,
    fallback: Mode,
    active: Mode,
    requested: Option<Mode>,
    next: Option<u64>,
    decoder: Box<dyn Decoder>,
}
impl<'a> ImageDecoder<'a> {
    pub fn open(
        image: &'a Image,
        entry: u64,
        arm: Option<Factory>,
        thumb: Option<Factory>,
    ) -> Result<Self> {
        let fallback = if image.header.arch == "thumb" {
            Mode::Thumb
        } else {
            Mode::Arm
        };
        let active = image.arm_region(entry).map_or(fallback, |r| r.mode);
        // A data start is handled by the scanner as an empty range with a stop reason.
        let initial = active.arch().unwrap_or(image.header.arch.as_str());
        let factory = if initial == "thumb" { thumb } else { arm };
        let decoder = factory.ok_or_else(|| format!("no decoder for {initial}"))?(
            initial,
            image.code_big_endian,
        )?;
        Ok(Self {
            image,
            arm,
            thumb,
            fallback,
            active,
            requested: None,
            next: None,
            decoder,
        })
    }
    fn reset(&mut self, mode: Mode, address: u64) -> Option<()> {
        let factory = if mode == Mode::Thumb {
            self.thumb
        } else {
            self.arm
        }?;
        let switching = mode != self.active;
        self.decoder = factory(mode.arch()?, self.image.code_big_endian).ok()?;
        self.active = mode;
        if mode == Mode::Thumb && !(switching && self.requested.is_some()) {
            replay_it(self.image, self.decoder.as_mut(), address)?;
        }
        Some(())
    }
}
impl Decoder for ImageDecoder<'_> {
    fn arm_mode_at(&mut self, mode: Option<Mode>) {
        self.requested = mode;
    }
    fn decode(&mut self, bytes: &[u8], address: u64) -> Option<Instruction> {
        let region = self.image.arm_region(address);
        let mode = region
            .filter(|r| r.mapping || r.start == address)
            .map(|r| r.mode)
            .or(self.requested)
            .or(region.map(|r| r.mode))
            .unwrap_or(self.fallback);
        if self.requested.is_some_and(|requested| requested != mode) {
            return None;
        }
        mode.arch()?;
        let alignment = if mode == Mode::Thumb { 2 } else { 4 };
        if !address.is_multiple_of(alignment) {
            return None;
        }
        if self.active != mode || (mode == Mode::Thumb && self.next != Some(address)) {
            self.reset(mode, address)?;
        }
        let next_start = self
            .image
            .arm_regions
            .partition_point(|r| r.start <= address);
        let bound = region
            .map(|r| r.end)
            .or_else(|| self.image.arm_regions.get(next_start).map(|r| r.start));
        let len = bound.map_or(bytes.len(), |end| bytes.len().min((end - address) as usize));
        self.next = None;
        let mut ins = self.decoder.decode(&bytes[..len], address)?;
        ins.arm_mode = Some(mode);
        if ins.arm_opcode() == "bx"
            && ins.relocation.is_none()
            && address.is_multiple_of(4)
            && ins.operands.len() == 1
            && matches!(&ins.operands[0].arg, crate::decode::Arg::Reg{name} if name == "pc")
        {
            ins.target = address
                .checked_add(if mode == Mode::Thumb { 4 } else { 8 })
                .filter(|t| *t <= u64::from(u32::MAX));
        }
        self.next = Some(ins.end());
        Some(ins)
    }
}

fn halfword(bytes: &[u8], offset: usize, big: bool) -> Option<u16> {
    let b = bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?;
    Some(if big {
        u16::from_be_bytes(b)
    } else {
        u16::from_le_bytes(b)
    })
}
fn width(half: u16) -> usize {
    if half >> 11 >= 0b11101 { 4 } else { 2 }
}
fn it(half: u16) -> bool {
    half >> 8 == 0xbf && half & 15 != 0
}

/// An interior range can start inside an IT block. Only the previous four
/// instructions can supply its predicate. Synchronize on a guaranteed Thumb
/// boundary before interpreting a candidate halfword as an instruction.
fn replay_it(image: &Image, decoder: &mut dyn Decoder, address: u64) -> Option<()> {
    let (section, _) = image.code(address)?;
    let base = image
        .arm_region(address)
        .map_or(section.address, |r| r.start);
    let bytes = image
        .bytes(section)
        .get((base - section.address) as usize..)?;
    let end = usize::try_from(address - base).ok()?;
    let big = image.code_big_endian;
    let mut pos = end.saturating_sub(18);
    if !(pos..end)
        .step_by(2)
        .any(|p| halfword(bytes, p, big).is_some_and(it))
    {
        return Some(());
    }
    // After a halfword that cannot begin a 32-bit instruction, the next
    // halfword is a boundary, whether the former was a narrow opcode or a suffix.
    let floor = pos.saturating_sub(4096);
    while pos > floor && width(halfword(bytes, pos - 2, big)?) == 4 {
        pos -= 2;
    }
    if pos == floor && floor != 0 {
        return None;
    }
    let mut candidate = None;
    while pos < end {
        let h = halfword(bytes, pos, big)?;
        if it(h) {
            candidate = Some((pos, 0));
        } else if let Some((_, n)) = &mut candidate {
            *n += 1;
            if *n == 4 {
                candidate = None;
            }
        }
        pos += width(h);
    }
    if pos != end {
        return None;
    }
    if let Some((mut p, _)) = candidate {
        while p < end {
            let ins = decoder.decode(&bytes[p..end], base + p as u64)?;
            if ins.size != 2 && ins.size != 4 {
                return None;
            }
            p += usize::from(ins.size);
        }
    }
    Some(())
}
