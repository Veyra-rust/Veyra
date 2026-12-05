//! Infer guarded dispatches from linked code and complete read-only table bytes.
mod aarch64;
use crate::{
    decode::{Arg, Flow, Instruction},
    image::Image,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, ops::Range};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JumpTable {
    pub address: u64,
    pub guard: u64,
    pub selector_address: u64,
    pub selector: String,
    pub guard_bypassed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoding: Option<TableEncoding>,
    /// Entries in index order, including duplicate case destinations.
    pub targets: Vec<u64>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct TableEncoding {
    pub entry_bytes: u8,
    pub signed: bool,
    pub scale: u8,
    pub relative_base: Option<u64>,
}

struct Dispatch<'a> {
    address: u64,
    encoding: TableEncoding,
    guard: &'a Instruction,
    compare: &'a Instruction,
    selector: &'a str,
}

fn reg(i: &Instruction, n: usize) -> Option<&str> {
    match &i.operands.get(n)?.arg {
        Arg::Reg { name } => Some(name),
        _ => None,
    }
}

fn clean(i: &Instruction) -> bool {
    !i.modified && i.relocation.is_none() && i.operands.iter().all(|o| !o.modified)
}

// A 32-bit destination write clears its parent's high bits on x86-64.
fn low32_matches(low: &str, full: &str) -> bool {
    (low.starts_with('e') && full.starts_with('r') && low[1..] == full[1..])
        || (full.starts_with('r') && low.strip_suffix('d') == Some(full))
}

pub(crate) fn recover(
    image: &Image,
    code: &BTreeMap<u64, Instruction>,
    jump: &Instruction,
    extent: Range<u64>,
    budget: usize,
) -> Option<JumpTable> {
    if jump.flow != Flow::Jump
        || !clean(jump)
        || !matches!(image.header.kind.as_str(), "Executable" | "Dynamic")
    {
        return None;
    }
    let dispatch = match image.header.arch.as_str() {
        "arm64" | "arm64e" if jump.mnemonic == "br" => aarch64::dispatch(code, jump)?,
        "x86" | "x86-64" if jump.mnemonic == "jmp" => x86_dispatch(image, code, jump)?,
        _ => return None,
    };
    read_table(image, jump, extent, budget, dispatch)
}

fn x86_dispatch<'a>(
    image: &Image,
    code: &'a BTreeMap<u64, Instruction>,
    jump: &'a Instruction,
) -> Option<Dispatch<'a>> {
    let mut pc = jump.address;
    let mut earlier = code.range(..pc).rev();
    let mut previous = || {
        let (_, i) = earlier.next()?;
        if i.end() != pc || !clean(i) {
            return None;
        }
        pc = i.address;
        Some(i)
    };
    let (table, index, width, relative) = match &jump.operands.first()?.arg {
        Arg::Reg { name } => {
            let add = previous()?;
            let load = previous()?;
            let lea = previous()?;
            let base = reg(add, 1)?;
            if add.mnemonic != "add"
                || reg(add, 0)? != name
                || base == name
                || load.mnemonic != "movsxd"
                || reg(load, 0)? != name
                || lea.mnemonic != "lea"
                || reg(lea, 0)? != base
            {
                return None;
            }
            let Arg::Mem {
                base: load_base,
                index,
                index_extend: None,
                scale: 4,
                displacement: 0,
                segment,
            } = &load.operands.get(1)?.arg
            else {
                return None;
            };
            if load_base != base || index == base || index.is_empty() || !segment.is_empty() {
                return None;
            }
            let Arg::Mem {
                base: rip,
                index: lea_index,
                displacement,
                segment,
                ..
            } = &lea.operands.get(1)?.arg
            else {
                return None;
            };
            if rip != "rip" || !lea_index.is_empty() || !segment.is_empty() {
                return None;
            }
            (
                lea.end().checked_add_signed(*displacement)?,
                index.as_str(),
                4usize,
                true,
            )
        }
        Arg::Mem {
            base,
            index,
            scale,
            index_extend: None,
            displacement,
            segment,
        } => {
            let width = usize::from(image.header.bits / 8);
            if image.header.kind != "Executable"
                || !base.is_empty()
                || !segment.is_empty()
                || index.is_empty()
                || *scale != width as i32
                || usize::from(jump.operands[0].width) != width * 8
            {
                return None;
            }
            let address = if width == 4 {
                *displacement as u32 as u64
            } else {
                *displacement as u64
            };
            (address, index.as_str(), width, false)
        }
        _ => return None,
    };
    let mut guard = previous()?;
    let selector = if guard.mnemonic == "mov" {
        let dst = reg(guard, 0)?;
        if dst != index && !(guard.operands[0].width == 32 && low32_matches(dst, index)) {
            return None;
        }
        let source = reg(guard, 1)?;
        guard = previous()?;
        source
    } else {
        index
    };
    let compare = previous()?;
    if compare.mnemonic != "cmp" || reg(compare, 0)? != selector {
        return None;
    }
    Some(Dispatch {
        address: table,
        encoding: TableEncoding {
            entry_bytes: width as u8,
            relative_base: relative.then_some(table),
            signed: relative,
            scale: 1,
        },
        compare,
        guard,
        selector,
    })
}

fn read_table(
    image: &Image,
    jump: &Instruction,
    extent: Range<u64>,
    budget: usize,
    d: Dispatch<'_>,
) -> Option<JumpTable> {
    let Dispatch {
        address: table,
        encoding,
        guard,
        compare,
        selector,
    } = d;
    if guard.flow != Flow::Conditional
        || guard
            .target
            .is_none_or(|a| !extent.contains(&a) || (guard.end()..jump.end()).contains(&a))
    {
        return None;
    }
    let Arg::Imm { value } = compare.operands.get(1)?.arg else {
        return None;
    };
    let bound = usize::try_from(value).ok()?;
    let count = match guard.mnemonic.as_str() {
        "ja" | "b.hi" => bound.checked_add(1)?,
        "jae" | "b.hs" => bound,
        _ => return None,
    };
    if count == 0 || count > budget.min(4096) {
        return None;
    }
    if encoding.relative_base.is_none() && image.header.kind != "Executable" {
        return None;
    }
    let width = usize::from(encoding.entry_bytes);
    let size = count.checked_mul(width)?;
    let end = table.checked_add(size as u64)?;
    if image.relocations.range(table..end).next().is_some() {
        return None;
    }
    let mut sections = image.sections.iter().filter(|s| {
        s.kind == "ReadOnlyData" && table >= s.address && end - s.address <= s.file_size.min(s.size)
    });
    let section = sections.next()?;
    if sections.next().is_some() {
        return None;
    }
    let offset = usize::try_from(table - section.address).ok()?;
    let bytes = image
        .bytes(section)
        .get(offset..offset.checked_add(size)?)?;
    let mut targets = Vec::with_capacity(count);
    for entry in bytes.chunks_exact(width) {
        let mut bytes = [0u8; 8];
        let raw = if image.header.big_endian {
            bytes[8 - width..].copy_from_slice(entry);
            u64::from_be_bytes(bytes)
        } else {
            bytes[..width].copy_from_slice(entry);
            u64::from_le_bytes(bytes)
        };
        let target = if let Some(base) = encoding.relative_base {
            let pad = 64 - width * 8;
            let delta = if encoding.signed {
                ((raw << pad) as i64) >> pad
            } else {
                i64::try_from(raw).ok()?
            };
            base.checked_add_signed(delta.checked_mul(i64::from(encoding.scale))?)?
        } else {
            raw
        };
        if image.header.arch.starts_with("arm64") && target % 4 != 0 {
            return None;
        }
        if !extent.contains(&target)
            || image.code(target).is_none()
            || (compare.address..jump.end()).contains(&target)
        {
            return None;
        }
        targets.push(target);
    }
    Some(JumpTable {
        address: table,
        guard: guard.address,
        selector_address: compare.address,
        selector: selector.into(),
        guard_bypassed: false,
        encoding: Some(encoding),
        targets,
    })
}
