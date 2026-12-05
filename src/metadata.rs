use crate::{Result, bounded, image::Image};
use object::read::elf::{ElfFile, FileHeader, ProgramHeader};
use object::read::macho::{Fixup, MachHeader, MachOFile};
use object::{
    NameOrOrdinal, Object, ObjectSection, ObjectSegment, ObjectSymbol, ObjectSymbolTable,
};
use serde_json::{Value, json};
fn text(s: &[u8]) -> String {
    String::from_utf8_lossy(s).into_owned()
}
fn name(s: NameOrOrdinal<&[u8]>) -> String {
    match s {
        NameOrOrdinal::Name(s) => text(s),
        NameOrOrdinal::Ordinal(i) => format!("#{i}"),
    }
}
fn mach<M: MachHeader>(m: &MachOFile<'_, M>, cmd: &str) -> Result<Value> {
    let mut rows = vec![];
    let e = m.endian();
    let segs = m.segments().collect::<Vec<_>>();
    let text_base = segs
        .iter()
        .find(|s| s.name().ok().flatten() == Some("__TEXT"))
        .map(|s| s.address());
    let mut commands = m.macho_load_commands()?;
    while let Some(c) = commands.next()? {
        if let Some(d) = c.dyld_chained_fixups()? {
            let fix = d.chained_fixups(e, m.data())?;
            for s in fix.segments(e)? {
                let s = s?;
                let idx = s.index() as usize;
                let seg = segs.get(idx).ok_or("invalid fixup segment")?;
                for record in s.fixups(
                    e,
                    text_base.ok_or("missing __TEXT for fixups")?,
                    seg.data()?,
                ) {
                    let (off, f) = record?;
                    let (kind, auth, detail) = match f {
                        Fixup::Rebase(v) => {
                            ("rebase", v.auth, json!({"target_offset":v.target_offset}))
                        }
                        Fixup::Bind(v) => (
                            "bind",
                            v.auth,
                            json!({"ordinal":v.ordinal,"addend":v.addend}),
                        ),
                        Fixup::SegmentedRebase(v) => (
                            "segmented_rebase",
                            v.auth,
                            json!({"segment":v.target_segment_index,"offset":v.target_segment_offset}),
                        ),
                        Fixup::KernelCacheRebase(v) => (
                            "cache_rebase",
                            v.auth,
                            json!({"level":v.cache_level,"target_offset":v.target_offset}),
                        ),
                    };
                    if cmd == "pac" && auth.is_none() {
                        continue;
                    }
                    bounded(rows.len())?;
                    rows.push(json!({"kind":kind,"address":seg.address().checked_add(off).ok_or("fixup address overflow")?,
                        "pointer_format":format!("{:?}",s.header().pointer_format.get(e)),"detail":detail,"authentication":auth.map(|a|json!({"key":format!("{:?}",a.key),"diversity":a.diversity,"address_diversity":a.addr_div}))}));
                }
            }
        }
    }
    Ok(json!(rows))
}
fn elf_segments<E: FileHeader>(f: &ElfFile<'_, E>, off: u64) -> Result<Value> {
    elf_program_headers::<E>(f.elf_program_headers(), f.endian(), off)
}
pub(crate) fn elf_program_headers<E: FileHeader>(
    segments: &[E::ProgramHeader],
    e: E::Endian,
    off: u64,
) -> Result<Value> {
    let mut rows = vec![];
    for p in segments {
        bounded(rows.len())?;
        rows.push(json!({"kind":format!("{:?}",p.p_type(e)),"address":p.p_vaddr(e).into(),"physical_address":p.p_paddr(e).into(),"size":p.p_memsz(e).into(),
            "file_offset":off.checked_add(p.p_offset(e).into()).ok_or("segment offset overflow")?,"file_size":p.p_filesz(e).into(),"flags":format!("{:?}",p.p_flags(e))}));
    }
    Ok(json!(rows))
}
pub fn strings(image: &Image, min: usize, limit: usize) -> Result<Value> {
    let mut out = vec![];
    if limit > 0 {
        visit_strings(image, min, |row| {
            out.push(row);
            Ok(out.len() < limit)
        })?;
    }
    Ok(Value::Array(out))
}

/// Visit printable runs in file order. A false return ends the scan immediately.
pub fn visit_strings(
    image: &Image,
    min: usize,
    mut visit: impl FnMut(Value) -> Result<bool>,
) -> Result<()> {
    for sec in &image.sections {
        crate::analysis::checkpoint()?;
        let data = image.bytes(sec);
        let mut i = 0;
        while i < data.len() {
            if i & 0xffff == 0 {
                crate::analysis::checkpoint()?;
            }
            let start = i;
            while i < data.len() && (0x20..=0x7e).contains(&data[i]) {
                i += 1;
                if i & 0xffff == 0 {
                    crate::analysis::checkpoint()?;
                }
            }
            if i - start >= min
                && !visit(
                    json!({"address":sec.address.checked_add(start as u64),"file_offset":sec.file_offset.map(|off|off+start as u64),"section":sec.name,
                "string":text(&data[start..i.min(start+4096)]),"length":i-start}),
                )?
            {
                return Ok(());
            }
            i += 1
        }
    }
    Ok(())
}
fn runtime(image: &Image) -> Result<Value> {
    let runtime = crate::runtime::Runtime::new(image)?;
    let mut out = vec![];
    for s in &image.sections {
        let data = image.bytes(s);
        match s.name.as_str() {
            "__objc_methname" | "__objc_classname" | "__objc_methtype" | "__swift5_reflstr" => {
                let mut off = 0;
                for bytes in data.split(|b| *b == 0) {
                    if !bytes.is_empty() {
                        bounded(out.len())?;
                        out.push(
                            json!({"address":s.address+off,"section":s.name,"name":text(bytes)}),
                        );
                    }
                    off += bytes.len() as u64 + 1;
                }
            }
            "__swift5_types" | "__swift5_protos" | "__swift5_proto" => {
                for (i, b) in data.as_chunks::<4>().0.iter().enumerate() {
                    let a = s.address + i as u64 * 4;
                    let d = if image.header.big_endian {
                        i32::from_be_bytes(*b)
                    } else {
                        i32::from_le_bytes(*b)
                    };
                    bounded(out.len())?;
                    out.push(json!({"section":s.name,"address":a,"relative_offset":d,"referenced_address":a.checked_add_signed(d as i64),"relocation":image.relocations.get(&a),"descriptor":a.checked_add_signed(d as i64).and_then(|t|runtime.swift(t))}));
                }
            }
            "__objc_classlist" | "__objc_catlist" | "__objc_selrefs" | "__objc_protolist" => {
                let n = image.header.bits as usize / 8;
                for (i, b) in data.chunks_exact(n).enumerate() {
                    let v = b.iter().enumerate().fold(0u64, |v, (j, b)| {
                        v | ((*b as u64)
                            << (8 * if image.header.big_endian {
                                n - 1 - j
                            } else {
                                j
                            }))
                    });
                    bounded(out.len())?;
                    out.push(json!({"section":s.name,"address":s.address+(i*n)as u64,"on_disk_pointer":v,"resolved":runtime.objc(s.address+(i*n)as u64,&s.name)}));
                }
            }
            _ => {}
        }
    }
    Ok(json!(out))
}
pub trait MetadataParser {
    fn inspect(&self, image: &Image) -> Result<Value>;
}
pub fn inspect(image: &Image, command: &str) -> Result<Value> {
    if image.header.segment_recovery {
        match command {
            "headers" | "segments" => {
                return crate::image::partial_elf::inspect(
                    image.data(),
                    image.header.bits,
                    command,
                );
            }
            "sections" | "symbols" => image.require_sections()?,
            _ => (),
        }
    }
    match command {
        "info" => {
            let mut header = json!(&image.header);
            if image.header.segment_recovery {
                header["debug"] = Value::Null;
            }
            return Ok(json!({"header":header,"warnings":image.warnings}));
        }
        "commands" if image.header.slice.cpu_type.is_some() => {
            return crate::macho::commands(image.data(), &image.header);
        }
        "sections" => return Ok(json!(image.sections)),
        "symbols" => return Ok(json!(image.symbols)),
        "metadata" => return runtime(image),
        "strings" => return strings(image, 4, 1_000_000),
        "slices" => {
            return Ok(json!(if image.header.slices.is_empty() {
                vec![image.header.slice.clone()]
            } else {
                image.header.slices.clone()
            }));
        }
        _ => {}
    }
    if image.header.format == "Raw" {
        return Ok(json!([]));
    }
    let f = image.object()?;
    let mut rows = vec![];
    match command {
        "headers" => return crate::headers::inspect(&f),
        "imports" => {
            for x in f.imports()? {
                bounded(rows.len())?;
                let x = x?;
                rows.push(json!({"name":name(x.name()),"library":text(x.library()),"weak":x.is_weak(),"flags":format!("{:?}",x.flags())}));
            }
        }
        "exports" => {
            if let Some(s) = &image.header.macho_exports {
                if let Some(err) = &s.diagnostic {
                    return Err(err.clone().into());
                }
                if s.status == crate::macho::ExportStatus::Empty {
                    return Ok(json!([]));
                }
            }
            for x in f.exports()? {
                bounded(rows.len())?;
                let x = x?;
                let mut row = json!({"name":name(x.name()),"target":format!("{:?}",x.target()),
            "address":match x.target(){object::ExportTarget::Address{address}=>Some(address),_=>None},"weak":x.is_weak()});
                if let Some(s) = &image.header.macho_exports {
                    row["source"] = json!(s.source());
                }
                rows.push(row);
            }
        }
        "libraries" => {
            for l in f.import_libraries()? {
                let l = l?;
                bounded(rows.len())?;
                rows.push(json!({"name":text(l.name()),"flags":format!("{:?}",l.flags())}));
            }
        }
        "segments" => {
            match &f {
                object::File::Elf32(e) => return elf_segments(e, image.header.slice.offset),
                object::File::Elf64(e) => return elf_segments(e, image.header.slice.offset),
                _ => {}
            }
            for s in f.segments() {
                let (off, n) = s.file_range();
                bounded(rows.len())?;
                rows.push(json!({"name":s.name()?,"address":s.address(),"size":s.size(),"file_offset":image.header.slice.offset.checked_add(off),"file_size":n,"permissions":format!("{:?}",s.permissions())}));
            }
        }
        "relocations" => {
            for r in image.relocations.values().flatten() {
                rows.push(json!(r))
            }
            if let Some(rs) = f.dynamic_relocations() {
                let table = f.dynamic_symbol_table();
                for (a, r) in rs {
                    bounded(rows.len())?;
                    let sym = match r.target() {
                        object::RelocationTarget::Symbol(i) => table
                            .as_ref()
                            .and_then(|t| t.symbol_by_index(i).ok())
                            .and_then(|s| s.name_bytes().ok().map(text)),
                        _ => None,
                    };
                    rows.push(json!({"address":a,"kind":format!("{:?}",r.kind()),"bits":r.size(),"addend":r.addend(),"target":sym,"dynamic":true}));
                }
            }
        }
        "commands" | "fixups" | "pac" => match &f {
            object::File::MachO32(m) => return mach(m, command),
            object::File::MachO64(m) => return mach(m, command),
            _ => {}
        },
        "debug" => {
            for s in f.sections() {
                if s.kind() == object::SectionKind::Debug || s.name()?.contains("debug") {
                    rows.push(
                        json!({"section":s.name()?,"size":s.size(),"file_range":s.file_range()}),
                    );
                }
            }
            if let Some(p) = f.pdb_info()? {
                rows.push(json!({"pdb":text(p.path()),"guid":p.guid(),"age":p.age()}));
            }
        }
        _ => return Err(format!("unknown metadata command {command}").into()),
    }
    Ok(json!(rows))
}
pub struct SourceMap<'a>(addr2line::Context<crate::dwarf::Reader<'a>>);
impl<'a> SourceMap<'a> {
    pub fn new(image: &'a Image) -> Result<Self> {
        if image.header.kind == "Relocatable" {
            return Err("source lookup requires a linked address space".into());
        }
        let dwarf = crate::dwarf::load(image)?;
        Ok(Self(addr2line::Context::from_dwarf(dwarf)?))
    }
    pub fn location(&self, address: u64) -> Result<Option<Value>> {
        Ok(self
            .0
            .find_location(address)?
            .map(|l| json!({"file":l.file,"line":l.line,"column":l.column})))
    }
}

/// Resolve every matching section. BSS addresses have no backing file offset.
pub fn mappings(image: &Image, address: Option<u64>, offset: Option<u64>) -> Result<Value> {
    let mut rows = vec![];
    for section in &image.sections {
        let delta = if let Some(off) = offset {
            let Some(d) = section
                .file_offset
                .and_then(|start| off.checked_sub(start))
                .filter(|d| *d < section.file_size.min(section.size))
            else {
                continue;
            };
            d
        } else if let Some(a) = address {
            let Some(d) = a.checked_sub(section.address).filter(|d| *d < section.size) else {
                continue;
            };
            d
        } else {
            continue;
        };
        let a = section.address + delta;
        rows.push(json!({"section":section.name,"address":a,"file_offset":section.file_offset.filter(|_|delta<section.file_size).and_then(|o|o.checked_add(delta)),
        "synthetic":section.synthetic,"executable":section.executable}));
    }
    if rows.is_empty() {
        return Err("no mapped section contains that address or file offset".into());
    }
    Ok(json!(rows))
}
pub fn debug_companion(image: &Image, path: &std::path::Path) -> Result<Image> {
    debug_companion_with_mode(image, path, crate::image::InputMode::Mapped)
}
pub fn debug_companion_with_mode(
    image: &Image,
    path: &std::path::Path,
    mode: crate::image::InputMode,
) -> Result<Image> {
    linked_companion(image, crate::image::map_file(path, mode)?)
}
pub(crate) fn linked_companion(image: &Image, map: memmap2::Mmap) -> Result<Image> {
    use crate::image::Loader;
    let companion = crate::image::FileLoader.load(
        map,
        &crate::image::LoadOptions {
            arch: Some(image.header.arch.clone()),
            ..Default::default()
        },
    )?;
    let f = image.object()?;
    let dbg = companion.object()?;
    let identity = match (f.mach_uuid()?, dbg.mach_uuid()?) {
        (Some(a), Some(b)) => a == b,
        _ => matches!((f.build_id()?,dbg.build_id()?),(Some(a),Some(b)) if a==b),
    };
    if !identity {
        return Err("debug companion UUID or build ID does not match the image".into());
    }
    Ok(companion)
}
