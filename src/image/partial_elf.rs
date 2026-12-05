//! Recover independently validated PT_LOAD mappings when the ELF section table is unreadable.
use super::{Header, Layout, LoadOptions, Section, Slice};
use crate::{
    Result,
    arm::{Markers, Mode},
};
use object::{
    Endianness, FileKind, elf,
    read::elf::{FileHeader, ProgramHeader},
};
use serde_json::Value;
use std::collections::BTreeMap;

pub(super) fn recover(
    data: &[u8],
    options: &LoadOptions,
    original: crate::Error,
) -> Result<Layout> {
    match FileKind::parse(data)? {
        FileKind::Elf32 => layout::<elf::FileHeader32<Endianness>>(data, options, original),
        FileKind::Elf64 => layout::<elf::FileHeader64<Endianness>>(data, options, original),
        _ => Err(original),
    }
}

fn layout<E: FileHeader>(
    data: &[u8],
    options: &LoadOptions,
    original: crate::Error,
) -> Result<Layout> {
    let h = E::parse(data)?;
    let e = h.endian()?;
    if h.e_version(e) != u32::from(elf::EV_CURRENT.0)
        || usize::from(h.e_ehsize(e)) != size_of::<E>()
        || h.e_phoff(e).into() < u64::from(h.e_ehsize(e))
        || h.e_shoff(e).into() == 0
        || h.sections(e, data).is_ok()
    {
        return Err(original);
    }
    let kind = match h.e_type(e) {
        elf::ET_EXEC => "Executable",
        elf::ET_DYN => "Dynamic",
        _ => return Err(original),
    };
    let arch = match (h.e_machine(e), h.is_type_64()) {
        (elf::EM_ARM, false) => "arm32",
        (elf::EM_AARCH64, true) => "arm64",
        (elf::EM_386, false) => "x86",
        (elf::EM_X86_64, true) => "x86-64",
        _ => return Err(original),
    };
    let requested = options.arch.as_deref().unwrap_or(arch);
    if requested != arch && !(arch == "arm32" && requested == "thumb") {
        return Err(format!("requested {requested}, ELF header identifies {arch}").into());
    }
    let mut sections = Vec::new();
    let mut warnings = vec![format!(
        "ELF section table unavailable ({original}). Mappings use independently validated PT_LOAD records."
    )];
    for (index, p) in h.program_headers(e, data)?.iter().enumerate() {
        crate::bounded(index)?;
        if p.p_type(e) != elf::PT_LOAD {
            continue;
        }
        let address = p.p_vaddr(e).into();
        let size = p.p_memsz(e).into();
        let align = p.p_align(e).into();
        let (offset, declared) = p.file_range(e);
        if declared > size
            || address.checked_add(size).is_none()
            || offset.checked_add(declared).is_none()
            || (align > 1 && (!align.is_power_of_two() || address % align != offset % align))
        {
            return Err("invalid ELF load segment bounds or alignment".into());
        }
        let file_size = declared.min((data.len() as u64).saturating_sub(offset));
        if file_size < declared {
            warnings.push(format!(
                "PT_LOAD[{index}] has {file_size} of {declared} file bytes"
            ));
        }
        sections.push(Section {
            index,
            name: format!("PT_LOAD[{index}]"),
            segment: None,
            kind: "LoadSegment".into(),
            address,
            original_address: address,
            size,
            file_offset: Some(offset),
            file_size,
            executable: (p.p_flags(e).0 & elf::PF_X.0) != 0,
            synthetic: false,
        });
    }
    if !sections.iter().any(|s| s.file_size > 0) {
        return Err(original);
    }
    let mut starts = BTreeMap::new();
    let mut markers = Markers::default();
    let entry = h.e_entry(e).into();
    let entry = (entry != 0).then(|| if arch == "arm32" { entry & !1 } else { entry });
    if let Some(pc) = entry {
        if let Some(s) = sections
            .iter()
            .find(|s| s.executable && pc.checked_sub(s.address).is_some_and(|d| d < s.file_size))
        {
            starts.insert(pc, "ELF entry".into());
            if arch == "arm32" && h.e_entry(e).into() & 1 != 0 {
                markers.put(s.index, pc, Mode::Thumb, false);
            }
        } else {
            warnings.push("ELF entry has no available executable file bytes".into());
        }
    }
    let big = h.is_big_endian();
    Ok(Layout {
        code_big_endian: big
            && arch != "arm64"
            && !(arch == "arm32" && h.e_flags(e).0 & elf::EF_ARM_BE8.0 != 0),
        header: Header {
            macho_exports: None,
            format: "Elf".into(),
            arch: requested.into(),
            kind: kind.into(),
            bits: if h.is_type_64() { 64 } else { 32 },
            big_endian: big,
            entry,
            slice: Slice {
                arch: requested.into(),
                offset: 0,
                size: data.len() as u64,
                ..Default::default()
            },
            slices: vec![],
            flags: format!("{:?}", h.e_flags(e)),
            debug: false,
            segment_recovery: true,
        },
        arm_regions: markers.regions(&sections),
        sections,
        starts,
        symbols: vec![],
        relocations: BTreeMap::new(),
        warnings,
    })
}

pub(crate) fn inspect(data: &[u8], bits: u8, command: &str) -> Result<Value> {
    fn metadata<E: FileHeader>(data: &[u8], command: &str) -> Result<Value> {
        let h = E::parse(data)?;
        let e = h.endian()?;
        if command == "headers" {
            return Ok(crate::headers::elf_header(h, e));
        }
        crate::metadata::elf_program_headers::<E>(h.program_headers(e, data)?, e, 0)
    }
    match bits {
        32 => metadata::<elf::FileHeader32<Endianness>>(data, command),
        64 => metadata::<elf::FileHeader64<Endianness>>(data, command),
        _ => Err("invalid ELF class".into()),
    }
}
