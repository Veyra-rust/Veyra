//! The FAT directory has its own integer widths and byte order. Its rows can
//! be inspected before any selected Mach-O payload is readable.
use super::{LoadOptions, Slice};
use crate::Result;

pub(crate) fn arch(cpu: u32, subtype: u32) -> String {
    match cpu {
        7 => "x86".into(),
        0x01000007 => "x86-64".into(),
        12 => "arm32".into(),
        0x0100000c if subtype & 0x00ff_ffff == 2 => "arm64e".into(),
        0x0100000c => "arm64".into(),
        0x0200000c => "arm64_32".into(),
        18 => "powerpc".into(),
        0x01000012 => "powerpc64".into(),
        _ => format!("cpu-{cpu:#x}"),
    }
}

pub fn directory(bytes: &[u8]) -> Result<Option<Vec<Slice>>> {
    let (wide, little) = match bytes.get(..4) {
        Some([0xca, 0xfe, 0xba, 0xbe]) => (false, false),
        Some([0xca, 0xfe, 0xba, 0xbf]) => (true, false),
        Some([0xbe, 0xba, 0xfe, 0xca]) => (false, true),
        Some([0xbf, 0xba, 0xfe, 0xca]) => (true, true),
        _ => return Ok(None),
    };
    let u32_at = |b: &[u8]| {
        let x = b[..4].try_into().unwrap();
        if little {
            u32::from_le_bytes(x)
        } else {
            u32::from_be_bytes(x)
        }
    };
    let u64_at = |b: &[u8]| {
        let x = b[..8].try_into().unwrap();
        if little {
            u64::from_le_bytes(x)
        } else {
            u64::from_be_bytes(x)
        }
    };
    let count = u32_at(bytes.get(4..8).ok_or("truncated FAT header")?) as usize;
    if count == 0 {
        return Err("empty FAT directory".into());
    }
    crate::bounded(count)?;
    let stride = if wide { 32 } else { 20 };
    let entries = bytes
        .get(8..8 + count * stride)
        .ok_or("truncated FAT architecture table")?;
    let mut slices = Vec::with_capacity(count);
    for (index, row) in entries.chunks_exact(stride).enumerate() {
        crate::bounded(index)?;
        let (cpu, sub) = (u32_at(row), u32_at(&row[4..]));
        let (offset, size, align) = if wide {
            (u64_at(&row[8..]), u64_at(&row[16..]), u32_at(&row[24..]))
        } else {
            (
                u32_at(&row[8..]) as u64,
                u32_at(&row[12..]) as u64,
                u32_at(&row[16..]),
            )
        };
        slices.push(Slice {
            arch: arch(cpu, sub),
            offset,
            size,
            index: Some(index),
            cpu_type: Some(cpu),
            cpu_subtype: Some(sub),
            align: Some(align),
        });
    }
    Ok(Some(slices))
}

pub(crate) fn select<'a>(rows: &'a [Slice], o: &LoadOptions) -> Result<&'a Slice> {
    let error = |reason: &str| {
        let names = rows
            .iter()
            .take(64)
            .enumerate()
            .map(|(i, r)| format!("{i}={}", r.arch))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "{reason}. Available slices: {names}{} (use --slice INDEX)",
            if rows.len() > 64 { ", …" } else { "" }
        )
    };
    let matches = |s: &Slice| {
        o.arch
            .as_deref()
            .is_none_or(|a| a == s.arch || (a == "thumb" && s.arch == "arm32"))
    };
    if let Some(i) = o.slice {
        return rows
            .get(i)
            .filter(|s| matches(s))
            .ok_or_else(|| error(&format!("no matching slice {i}")).into());
    }
    let mut candidates = rows.iter().filter(|s| matches(s));
    let first = candidates.next().ok_or_else(|| {
        error(&format!(
            "requested architecture {} is absent",
            o.arch.as_deref().unwrap_or("")
        ))
    })?;
    if o.arch.is_some() && candidates.next().is_some() {
        return Err(error("ambiguous architecture").into());
    }
    Ok(first)
}

pub(crate) fn thin(bytes: &[u8]) -> Option<Slice> {
    let (cpu, sub) = thin_cpu(bytes)?;
    Some(Slice {
        index: Some(0),
        arch: arch(cpu, sub),
        cpu_type: Some(cpu),
        cpu_subtype: Some(sub),
        size: bytes.len() as u64,
        ..Default::default()
    })
}

pub(crate) fn thin_cpu(bytes: &[u8]) -> Option<(u32, u32)> {
    let little = match bytes.get(..4)? {
        [0xcf | 0xce, 0xfa, 0xed, 0xfe] => true,
        [0xfe, 0xed, 0xfa, 0xcf | 0xce] => false,
        _ => return None,
    };
    let field = |r: std::ops::Range<usize>| {
        let b = bytes.get(r)?.try_into().ok()?;
        Some(if little {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        })
    };
    Some((field(4..8)?, field(8..12)?))
}
