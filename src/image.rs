pub(crate) mod partial_elf;
pub mod universal;
use crate::{Result, bounded};
use memmap2::{Mmap, MmapMut};
use object::{Architecture, Object, ObjectSection, ObjectSegment, ObjectSymbol};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs::File, io::Read, path::Path, sync::OnceLock};

#[derive(Clone, Default, Debug)]
pub struct LoadOptions {
    pub slice: Option<usize>,
    pub arch: Option<String>,
    pub raw: bool,
    pub base: u64,
}
#[derive(Default, Debug, Serialize, Deserialize, Clone)]
pub struct Slice {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_type: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_subtype: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub align: Option<u32>,

    pub arch: String,
    pub offset: u64,
    pub size: u64,
}
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Header {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macho_exports: Option<crate::macho::ExportData>,
    pub format: String,
    pub arch: String,
    pub kind: String,
    pub bits: u8,
    pub big_endian: bool,
    pub entry: Option<u64>,
    pub slice: Slice,
    pub slices: Vec<Slice>,
    pub flags: String,
    pub debug: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub segment_recovery: bool,
}
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Section {
    pub index: usize,
    pub name: String,
    pub segment: Option<String>,
    pub kind: String,
    pub address: u64,
    pub original_address: u64,
    pub size: u64,
    pub file_offset: Option<u64>,
    pub file_size: u64,
    pub executable: bool,
    pub synthetic: bool,
}
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Symbol {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<crate::macho::NameSource>,
    pub name: String,
    pub address: Option<u64>,
    pub size: u64,
    pub kind: String,
    pub scope: String,
    pub undefined: bool,
    pub thumb: bool,
}
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Relocation {
    pub address: u64,
    pub target: String,
    pub target_address: Option<u64>,
    pub kind: String,
    pub bits: u8,
    pub addend: i64,
    pub implicit: bool,
}
#[derive(Serialize, Deserialize)]
pub struct Layout {
    pub header: Header,
    pub code_big_endian: bool,
    pub arm_regions: Vec<crate::arm::Region>,
    pub sections: Vec<Section>,
    pub symbols: Vec<Symbol>,
    pub starts: BTreeMap<u64, String>,
    pub relocations: BTreeMap<u64, Vec<Relocation>>,
    pub warnings: Vec<String>,
}
pub struct Image {
    objc: OnceLock<crate::runtime::Methods>,
    stubs: OnceLock<Option<crate::macho::stubs::Table>>,
    recovery: OnceLock<crate::macho::Recovery>,
    layout: Layout,
    code_sections: Vec<usize>,
    map: Mmap,
    digest: OnceLock<String>,
}
impl std::ops::Deref for Image {
    type Target = Layout;
    fn deref(&self) -> &Layout {
        &self.layout
    }
}
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum InputMode {
    #[default]
    Mapped,
    Snapshot,
}
pub(crate) fn map_file(path: &Path, mode: InputMode) -> Result<Mmap> {
    let mut file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > 16 << 30 {
        return Err("expected a nonempty regular file of at most 16 GiB".into());
    }
    if mode == InputMode::Snapshot {
        let mut copy = MmapMut::map_anon(usize::try_from(meta.len())?)?;
        for chunk in copy.chunks_mut(1 << 20) {
            crate::analysis::checkpoint()?;
            file.read_exact(chunk)?;
        }
        let after = file.metadata()?;
        if meta.len() != after.len() || meta.modified().ok() != after.modified().ok() {
            return Err("input changed while taking a snapshot".into());
        }
        return Ok(copy.make_read_only()?);
    }
    // Mapped mode requires a stable input. Snapshot mode owns its backing bytes.
    Ok(unsafe { Mmap::map(&file)? })
}
pub fn universal_slices(
    path: &Path,
    o: &LoadOptions,
    mode: InputMode,
) -> Result<Option<Vec<Slice>>> {
    let rows = universal::directory(&map_file(path, mode)?)?;
    if let Some(rows) = &rows {
        universal::select(rows, o)?;
    }
    Ok(rows)
}
fn hex_digest(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        text.push(char::from(DIGITS[usize::from(b >> 4)]));
        text.push(char::from(DIGITS[usize::from(b & 0xf)]));
    }
    text
}
pub(crate) fn project_digest(data: &[u8]) -> Result<String> {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    for chunk in data.chunks(4 << 20) {
        crate::analysis::checkpoint()?;
        hash.update(chunk);
    }
    Ok(hex_digest(&hash.finalize()))
}
pub trait Loader {
    fn load(&self, map: Mmap, options: &LoadOptions) -> Result<Image>;
}
pub struct FileLoader;
fn arch(a: Architecture) -> String {
    match a {
        Architecture::Aarch64 => "arm64",
        Architecture::X86_64 => "x86-64",
        Architecture::I386 => "x86",
        Architecture::Arm => "arm32",
        _ => "unknown",
    }
    .into()
}
fn range(bytes: &[u8], offset: u64, size: u64) -> Result<&[u8]> {
    let end = offset.checked_add(size).ok_or("file range overflow")?;
    bytes
        .get(usize::try_from(offset)?..usize::try_from(end)?)
        .ok_or_else(|| "file range exceeds input".into())
}
impl Loader for FileLoader {
    fn load(&self, map: Mmap, o: &LoadOptions) -> Result<Image> {
        Image::parse(map, o)
    }
}
impl Image {
    pub(crate) fn parse(map: Mmap, o: &LoadOptions) -> Result<Self> {
        if !o.raw
            && let Some(rows) = universal::directory(&map)?
        {
            let selected = universal::select(&rows, o)?.clone();
            let context = format!(
                "slice {} ({}) at file offset {:#x}",
                selected.index.unwrap(),
                selected.arch,
                selected.offset
            );
            let payload = range(&map, selected.offset, selected.size)
                .map_err(|e| format!("{context}: {e}"))?;
            let (cpu, sub) = universal::thin_cpu(payload)
                .ok_or_else(|| format!("{context}: invalid Mach-O header"))?;
            if Some(cpu) != selected.cpu_type
                || Some(sub & 0xffffff) != selected.cpu_subtype.map(|v| v & 0xffffff)
            {
                return Err(format!(
                    "{context}: Mach-O CPU type/subtype disagrees with the FAT directory"
                )
                .into());
            }
            let stride = if matches!(
                map.get(..4),
                Some([0xca, 0xfe, 0xba, 0xbf] | [0xbf, 0xba, 0xfe, 0xca])
            ) {
                32
            } else {
                20
            };
            if selected.offset < (8 + rows.len() * stride) as u64
                || !1u64
                    .checked_shl(selected.align.unwrap())
                    .is_some_and(|a| selected.offset.is_multiple_of(a))
            {
                return Err(
                    format!("{context}: invalid FAT payload placement or alignment").into(),
                );
            }
            return Self::parse_selected(map, o, selected, rows)
                .map_err(|e| format!("{context}: {e}").into());
        }
        let mut selected = Slice {
            size: map.len() as u64,
            ..Default::default()
        };
        if !o.raw
            && let Some(thin) = universal::thin(&map)
        {
            selected = thin;
            universal::select(std::slice::from_ref(&selected), o)?;
        } else if o.slice.is_some() {
            return Err("--slice requires Mach-O input".into());
        }
        Self::parse_selected(map, o, selected, vec![])
    }
    fn parse_selected(
        map: Mmap,
        o: &LoadOptions,
        selected: Slice,
        slices: Vec<Slice>,
    ) -> Result<Self> {
        let mut header = Header {
            format: "Raw".into(),
            macho_exports: None,
            segment_recovery: false,
            kind: "Raw".into(),
            arch: o.arch.clone().unwrap_or_default(),
            bits: 64,
            big_endian: false,
            entry: None,
            slice: selected,
            slices,
            flags: String::new(),
            debug: false,
        };
        let mut markers = crate::arm::Markers::default();
        let mut code_big_endian = false;
        let mut sections = vec![];
        let mut symbols = vec![];
        let mut starts = BTreeMap::new();
        let mut relocs: BTreeMap<u64, Vec<Relocation>> = BTreeMap::new();
        let mut warnings = vec![];
        let recovery = OnceLock::new();
        if o.raw {
            header.bits = match header.arch.as_str() {
                "x86" | "arm32" | "thumb" => 32,
                "x86-64" | "arm64" | "arm64e" => 64,
                _ => {
                    return Err(
                        "raw input requires --arch arm64|arm64e|arm32|thumb|x86|x86-64".into(),
                    );
                }
            };
            o.base
                .checked_add(header.slice.size)
                .ok_or("raw address overflow")?;
            header.entry = Some(o.base);
            header.slice.arch = header.arch.clone();
            sections.push(Section {
                index: 0,
                name: "image".into(),
                segment: None,
                kind: "Raw".into(),
                address: o.base,
                original_address: o.base,
                size: header.slice.size,
                file_offset: Some(0),
                file_size: header.slice.size,
                executable: true,
                synthetic: false,
            });
        } else {
            let data = range(&map, header.slice.offset, header.slice.size)?;
            let f = match crate::macho::parse_object(data, &header.slice, &recovery) {
                Ok(f) => f,
                Err(error) if header.slices.is_empty() && data.starts_with(b"\x7fELF") => {
                    let layout = partial_elf::recover(data, o, error)?;
                    return Self::from_layout(layout, map);
                }
                Err(error) => return Err(error),
            };
            if let Some(r) = recovery.get() {
                warnings.extend_from_slice(&r.warnings);
            }
            header.arch = if header.slice.cpu_type.is_some() {
                header.slice.arch.clone()
            } else {
                arch(f.architecture())
            };
            if let Some(a) = &o.arch {
                if a != &header.arch && !(a == "thumb" && header.arch == "arm32") {
                    return Err(format!("requested {a}, image is {}", header.arch).into());
                }
                header.arch = a.clone();
            }
            header.slice.arch = header.arch.clone();
            header.format = format!("{:?}", f.format());
            header.kind = format!("{:?}", f.kind());
            header.bits = if f.is_64() { 64 } else { 32 };
            header.big_endian = !f.is_little_endian();
            code_big_endian = header.big_endian
                && f.architecture() != Architecture::Aarch64
                && !(f.architecture() == Architecture::Arm
                    && matches!(f.flags(), object::FileFlags::Elf{e_flags,..} if e_flags.0 & object::elf::EF_ARM_BE8.0 != 0));
            header.debug = f.has_debug_symbols();
            header.flags = format!("{:?}", f.flags());
            let synthetic = f.kind() == object::ObjectKind::Relocatable;
            let mut next = 0x1_0000u64;
            let mut by_index = BTreeMap::new();
            for s in f.sections() {
                bounded(sections.len())?;
                let address = if synthetic {
                    let align = s.align().max(16);
                    if !align.is_power_of_two() {
                        return Err("invalid section alignment".into());
                    }
                    next = next.checked_add(align - 1).ok_or("alignment overflow")? & !(align - 1);
                    let a = next;
                    next = next
                        .checked_add(s.size().max(1))
                        .ok_or("section size overflow")?;
                    a
                } else {
                    s.address()
                };
                address
                    .checked_add(s.size())
                    .ok_or("section address overflow")?;
                let (offset, size) = match s.file_range() {
                    Some((off, n)) => {
                        if range(data, off, n).is_err() {
                            warnings.push(format!(
                                "section {} has truncated data at file offset {:#x} in slice {}",
                                s.index().0,
                                header.slice.offset.saturating_add(off),
                                header.slice.index.unwrap_or(0)
                            ))
                        }
                        (
                            off.checked_add(header.slice.offset),
                            n.min((data.len() as u64).saturating_sub(off)),
                        )
                    }
                    None => (None, 0),
                };
                let name = String::from_utf8_lossy(s.name_bytes()?).into_owned();
                let segment = s.segment_name()?.map(str::to_owned);
                by_index.insert(s.index().0, sections.len());
                sections.push(Section {
                    index: s.index().0,
                    name,
                    segment,
                    kind: format!("{:?}", s.kind()),
                    address,
                    original_address: s.address(),
                    size: s.size(),
                    file_offset: offset,
                    file_size: size,
                    executable: s.kind() == object::SectionKind::Text,
                    synthetic,
                });
            }
            // Executables without a section table can still have executable load segments.
            if !sections.iter().any(|s| s.executable) {
                for seg in f.segments().filter(|s| s.permissions().executable()) {
                    let (off, n) = seg.file_range();
                    range(data, off, n)?;
                    seg.address()
                        .checked_add(seg.size())
                        .ok_or("segment overflow")?;
                    sections.push(Section {
                        index: usize::MAX - sections.len(),
                        name: "executable segment".into(),
                        segment: None,
                        kind: "Segment".into(),
                        address: seg.address(),
                        original_address: seg.address(),
                        size: seg.size(),
                        file_offset: Some(header.slice.offset + off),
                        file_size: n,
                        executable: true,
                        synthetic: false,
                    });
                }
            }
            let location = |s: &object::Symbol<'_, '_>| -> Option<u64> {
                let section = &sections[*by_index.get(&s.section_index()?.0)?];
                let a = if f.architecture() == Architecture::Arm
                    && s.kind() == object::SymbolKind::Text
                {
                    s.address() & !1
                } else {
                    s.address()
                };
                section
                    .address
                    .checked_add(a.checked_sub(section.original_address)?)
            };
            let mut bad_names = 0usize;
            for s in f.symbols().chain(f.dynamic_symbols()) {
                bounded(symbols.len())?;
                let name = match s.name_bytes() {
                    Ok(name) => String::from_utf8_lossy(name).into_owned(),
                    Err(_) if header.slice.cpu_type.is_some() => {
                        bad_names += 1;
                        continue;
                    }
                    Err(err) => return Err(err.into()),
                };
                if name.is_empty() {
                    continue;
                }
                let address = location(&s);
                if let Some(a) = address.filter(|_| {
                    s.kind() == object::SymbolKind::Text
                        && !name.starts_with('$')
                        && !name.starts_with("ltmp")
                        && !name.starts_with("LBB")
                }) {
                    starts.entry(a).or_insert_with(|| "symbol".into());
                }
                let thumb = f.architecture() == Architecture::Arm
                    && (s.address() & 1 == 1
                        || matches!(s.flags(),object::SymbolFlags::MachO{n_desc,..} if n_desc.0 & 8 !=0));
                if f.architecture() == Architecture::Arm
                    && let (Some(a), Some(section)) = (address, s.section_index())
                {
                    use crate::arm::Mode;
                    if f.format() == object::BinaryFormat::Elf
                        && s.is_local()
                        && s.size() == 0
                        && s.kind() == object::SymbolKind::Unknown
                        && let Some(kind) = Mode::mapping(&name)
                    {
                        markers.put(section.0, a, kind, true);
                    } else if s.kind() == object::SymbolKind::Text {
                        markers.put(
                            section.0,
                            a,
                            if thumb { Mode::Thumb } else { Mode::Arm },
                            false,
                        );
                    }
                }
                symbols.push(Symbol {
                    source: header
                        .slice
                        .cpu_type
                        .map(|_| crate::macho::NameSource::LcSymtab),
                    name,
                    address,
                    size: s.size(),
                    kind: format!("{:?}", s.kind()),
                    scope: format!("{:?}", s.scope()),
                    undefined: s.is_undefined(),
                    thumb,
                });
            }
            header.entry = if synthetic {
                None
            } else {
                Some(f.entry()).filter(|&a| a != 0)
            };
            match &f {
                object::File::MachO32(m) => {
                    crate::macho::collect(m, &mut header, &mut starts, &mut warnings, bad_names)?
                }
                object::File::MachO64(m) => {
                    crate::macho::collect(m, &mut header, &mut starts, &mut warnings, bad_names)?
                }
                _ => {}
            }
            use crate::macho::ExportStatus;
            if (!synthetic
                || header
                    .macho_exports
                    .as_ref()
                    .is_some_and(|s| s.status == ExportStatus::Present))
                && header.macho_exports.as_ref().is_none_or(|s| {
                    matches!(s.status, ExportStatus::Absent | ExportStatus::Present)
                })
                && let Err(err) = crate::discovery::exports(
                    &f,
                    &sections,
                    &mut starts,
                    &mut symbols,
                    header.macho_exports.as_ref().map(|s| s.source()),
                )
            {
                if err.downcast_ref::<object::Error>().is_none() {
                    return Err(err);
                }
                warnings.push(if let Some(summary) = &mut header.macho_exports {
                    summary.failed(&header.slice, &err)
                } else {
                    format!("optional export metadata: {err}")
                });
            }
            if !synthetic && let Err(e) = crate::discovery::linked(&f, &sections, &mut starts) {
                warnings.push(format!("optional function metadata: {e}"));
            }
            symbols.sort_by(|a, b| (a.address, &a.name).cmp(&(b.address, &b.name)));
            symbols.dedup_by(|a, b| a.address == b.address && a.name == b.name);
            for s in f.sections() {
                let base = sections[by_index[&s.index().0]].address;
                for (off, r) in s.relocations() {
                    bounded(relocs.len())?;
                    let address = base.checked_add(off).ok_or("relocation overflow")?;
                    let (target, target_address) = match r.target() {
                        object::RelocationTarget::Symbol(i) => {
                            match f.symbol_by_index(i).and_then(|sym| {
                                Ok((
                                    String::from_utf8_lossy(sym.name_bytes()?).into_owned(),
                                    location(&sym),
                                ))
                            }) {
                                Ok(target) => target,
                                Err(_) if header.slice.cpu_type.is_some() => {
                                    (format!("unresolved symbol index {}", i.0), None)
                                }
                                Err(err) => return Err(err.into()),
                            }
                        }
                        object::RelocationTarget::Section(i) => {
                            let t = &sections
                                [*by_index.get(&i.0).ok_or("missing relocation section")?];
                            (t.name.clone(), Some(t.address))
                        }
                        t => (format!("{t:?}"), None),
                    };
                    relocs.entry(address).or_default().push(Relocation {
                        address,
                        target,
                        target_address,
                        kind: format!("{:?}", r.kind()),
                        bits: r.size(),
                        addend: r.addend(),
                        implicit: r.has_implicit_addend(),
                    });
                }
            }
            if f.architecture() == Architecture::Arm
                && let Some(entry) = header.entry
            {
                let a = entry & !1;
                if entry & 1 != 0
                    && let Some(section) = sections.iter().find(|s| {
                        s.executable && a.checked_sub(s.address).is_some_and(|off| off < s.size)
                    })
                {
                    markers.put(section.index, a, crate::arm::Mode::Thumb, false);
                }
                header.entry = Some(a);
            }
        }
        if let Some(a) = header.entry {
            starts.entry(a).or_insert_with(|| {
                if o.raw {
                    "raw base".into()
                } else {
                    "entry".into()
                }
            });
        }
        let mut image = Self::from_layout(
            Layout {
                header,
                code_big_endian,
                arm_regions: markers.regions(&sections),
                sections,
                symbols,
                starts,
                relocations: relocs,
                warnings,
            },
            map,
        )?;
        image.recovery = recovery;
        let valid = image
            .starts
            .keys()
            .copied()
            .filter(|a| image.code(*a).is_some())
            .collect::<std::collections::BTreeSet<_>>();
        image.layout.starts.retain(|a, _| valid.contains(a));
        Ok(image)
    }
}
impl Image {
    pub(crate) fn layout(&self) -> &Layout {
        &self.layout
    }
    pub fn from_layout(layout: Layout, map: Mmap) -> Result<Self> {
        range(&map, layout.header.slice.offset, layout.header.slice.size)?;
        let mut code_sections = vec![];
        for (i, s) in layout.sections.iter().enumerate() {
            s.address
                .checked_add(s.size)
                .ok_or("section address overflow")?;
            if s.file_size > 0 {
                let relative = s
                    .file_offset
                    .and_then(|a| a.checked_sub(layout.header.slice.offset))
                    .ok_or("invalid section file offset")?;
                if relative
                    .checked_add(s.file_size)
                    .is_none_or(|end| end > layout.header.slice.size)
                {
                    return Err("section exceeds selected slice".into());
                }
            }
            if s.executable && s.file_size.min(s.size) > 0 {
                code_sections.push(i)
            }
        }
        code_sections.sort_by_key(|i| layout.sections[*i].address);
        for pair in code_sections.windows(2) {
            let a = &layout.sections[pair[0]];
            if a.address + a.size.min(a.file_size) > layout.sections[pair[1]].address {
                return Err("overlapping executable mappings".into());
            }
        }
        let mut prior_end = 0;
        for region in &layout.arm_regions {
            let section = code_sections
                .partition_point(|&i| layout.sections[i].address <= region.start)
                .checked_sub(1)
                .map(|i| &layout.sections[code_sections[i]])
                .ok_or("invalid ARM mapping start")?;
            if region.start < prior_end
                || region.start >= region.end
                || region.end > section.address + section.size.min(section.file_size)
            {
                return Err("invalid ARM mapping interval".into());
            }
            prior_end = region.end;
        }
        Ok(Self {
            layout,
            code_sections,
            map,
            digest: OnceLock::new(),
            objc: OnceLock::new(),
            stubs: OnceLock::new(),
            recovery: OnceLock::new(),
        })
    }
    pub fn open(path: &Path, o: &LoadOptions) -> Result<Self> {
        Self::open_with_mode(path, o, InputMode::Mapped)
    }
    pub fn open_with_mode(path: &Path, o: &LoadOptions, mode: InputMode) -> Result<Self> {
        FileLoader.load(map_file(path, mode)?, o)
    }
    pub fn data(&self) -> &[u8] {
        range(&self.map, self.header.slice.offset, self.header.slice.size).expect("validated slice")
    }
    pub(crate) fn require_sections(&self) -> Result<()> {
        if self.header.segment_recovery {
            return Err(
                "ELF section table unavailable. Use segments or map for recovered mappings.".into(),
            );
        }
        Ok(())
    }
    pub(crate) fn methods(&self) -> crate::Result<&crate::runtime::Methods> {
        if self.objc.get().is_none() {
            let _ = self.objc.set(crate::runtime::Methods::read(self)?);
        }
        Ok(self.objc.get().unwrap())
    }
    pub(crate) fn import_pointer(&self, target: u64) -> Option<crate::macho::stubs::ImportStub> {
        self.stubs
            .get_or_init(|| crate::macho::stubs::Table::read(self))
            .as_ref()?
            .pointer(self, target)
    }
    pub(crate) fn import_stub(&self, target: u64) -> Option<crate::macho::stubs::ImportStub> {
        self.stubs
            .get_or_init(|| crate::macho::stubs::Table::read(self))
            .as_ref()?
            .lookup(self, target)
    }
    pub fn object(&self) -> Result<object::File<'_>> {
        self.require_sections()?;
        crate::macho::parse_object(self.data(), &self.header.slice, &self.recovery)
    }
    pub fn bytes(&self, s: &Section) -> &[u8] {
        s.file_offset
            .and_then(|off| range(&self.map, off, s.file_size).ok())
            .unwrap_or(&[])
    }
    pub fn code(&self, address: u64) -> Option<(&Section, &[u8])> {
        let index = self
            .code_sections
            .partition_point(|i| self.sections[*i].address <= address)
            .checked_sub(1)?;
        let s = &self.sections[self.code_sections[index]];
        let off = address - s.address;
        let size = s.file_size.min(s.size);
        if off >= size {
            return None;
        }
        Some((s, self.bytes(s).get(off as usize..size as usize)?))
    }
    pub fn symbols_at(&self, a: u64) -> impl Iterator<Item = &Symbol> {
        let i = self.symbols.partition_point(|s| s.address < Some(a));
        self.symbols[i..]
            .iter()
            .take_while(move |s| s.address == Some(a))
    }
    pub fn digest(&self) -> &str {
        self.digest.get_or_init(|| {
            use sha2::{Digest, Sha256};
            hex_digest(&Sha256::digest(&self.map))
        })
    }
    pub fn name(&self, a: u64) -> Option<&str> {
        let i = self.symbols.partition_point(|s| s.address < Some(a));
        self.symbols[i..]
            .iter()
            .take_while(|s| s.address == Some(a))
            .find(|s| s.kind == "Text" && !s.name.starts_with("ltmp") && !s.name.starts_with('$'))
            .map(|s| s.name.as_str())
    }
    pub fn resolve(&self, s: &str) -> Result<u64> {
        if let Ok(a) = crate::number(s) {
            return Ok(a);
        }
        let exact = self
            .symbols
            .iter()
            .filter(|x| x.name == s)
            .filter_map(|x| x.address)
            .collect::<std::collections::BTreeSet<_>>();
        let found = if exact.is_empty() {
            self.symbols
                .iter()
                .filter(|x| x.name.strip_prefix('_') == Some(s))
                .filter_map(|x| x.address)
                .collect()
        } else {
            exact
        };
        match found.len() {
            1 => Ok(*found.first().unwrap()),
            0 => Err(format!("unknown symbol {s}").into()),
            _ => Err(format!("ambiguous symbol {s}, use an address").into()),
        }
    }
}
