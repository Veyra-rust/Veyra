//! Linked DWARF sections borrowed from the image or backed by bounded decompression.
use crate::{Result, image::Image};
use gimli::{Dwarf, DwarfPackage, EndianReader, RunTimeEndian, SectionId, UnitRef, UnitType};
use object::{CompressionFormat, Object, ObjectSection};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    io::Read,
    ops::Deref,
    path::Path,
    rc::Rc,
};

#[derive(Clone, Debug)]
pub(crate) enum Bytes<'a> {
    Mapped(&'a [u8]),
    Expanded(Rc<Vec<u8>>),
}
impl Deref for Bytes<'_> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Self::Mapped(data) => data,
            Self::Expanded(data) => data,
        }
    }
}
// Both variants retain the same immutable allocation across moves and clones.
unsafe impl gimli::StableDeref for Bytes<'_> {}
unsafe impl gimli::CloneStableDeref for Bytes<'_> {}

pub(crate) type Reader<'a> = EndianReader<RunTimeEndian, Bytes<'a>>;

pub(crate) fn load(image: &Image) -> Result<Dwarf<Reader<'_>>> {
    let file = image.object()?;
    Dwarf::load(sections(&file, false, &mut 0))
}

fn endian(file: &object::File<'_>) -> RunTimeEndian {
    if file.is_little_endian() {
        RunTimeEndian::Little
    } else {
        RunTimeEndian::Big
    }
}

fn sections<'file, 'data>(
    file: &'file object::File<'data>,
    split: bool,
    expanded: &'file mut u64,
) -> impl FnMut(SectionId) -> Result<Reader<'data>> + 'file {
    let endian = endian(file);
    move |id| {
        crate::analysis::checkpoint()?;
        let name = if split {
            id.dwo_name()
        } else {
            Some(id.name())
        };
        let Some(section) = name.and_then(|name| file.section_by_name(name)) else {
            return Ok(EndianReader::new(Bytes::Mapped(&[]), endian));
        };
        let data = section.compressed_data()?;
        if data.format != CompressionFormat::None {
            *expanded = expanded
                .checked_add(data.uncompressed_size)
                .ok_or("debug section size overflow")?;
            if data.uncompressed_size > 128 << 20 || *expanded > 512 << 20 {
                return Err("compressed DWARF exceeds the expansion limit".into());
            }
        }
        let bytes = if data.format == CompressionFormat::Zstandard {
            let mut decoder =
                ruzstd::decoding::StreamingDecoder::new_with_max_window_size(data.data, 32 << 20)?;
            let mut output = vec![0; usize::try_from(data.uncompressed_size)?];
            for chunk in output.chunks_mut(1 << 20) {
                crate::analysis::checkpoint()?;
                decoder.read_exact(chunk)?;
            }
            if decoder.read(&mut [0])? != 0 || !decoder.into_inner().is_empty() {
                return Err("invalid zstd debug section length".into());
            }
            Bytes::Expanded(Rc::new(output))
        } else {
            match data.decompress()? {
                Cow::Borrowed(bytes) => Bytes::Mapped(bytes),
                Cow::Owned(bytes) => Bytes::Expanded(Rc::new(bytes)),
            }
        };
        Ok(EndianReader::new(bytes, endian))
    }
}

pub(crate) enum Companion {
    Linked(Box<Image>),
    Split(memmap2::Mmap),
}

impl Companion {
    pub fn open(image: &Image, path: &Path, mode: crate::image::InputMode) -> Result<Self> {
        let map = crate::image::map_file(path, mode)?;
        if image.header.format == "Elf"
            && let Ok(file) = object::File::parse(&*map)
            && file.format() == object::BinaryFormat::Elf
            && file.section_by_name(".debug_info.dwo").is_some()
        {
            if image.header.kind == "Relocatable" {
                return Err("split DWARF requires a linked skeleton image".into());
            }
            return Ok(Self::Split(map));
        }
        Ok(Self::Linked(Box::new(crate::metadata::linked_companion(
            image, map,
        )?)))
    }
}

/// Each packaged contribution has an independent debug-info offset space.
pub(crate) fn visit_split<'data>(
    image: &'data Image,
    bytes: &'data [u8],
    mut visit: impl FnMut(u64, UnitRef<'_, Reader<'data>>) -> Result<()>,
) -> Result<()> {
    let mut expanded = 0;
    let skeleton_file = image.object()?;
    let parent = Dwarf::load(sections(&skeleton_file, false, &mut expanded))?;
    let mut skeletons = BTreeMap::new();
    let mut units = parent.units();
    let mut count = 0;
    while let Some(header) = units.next()? {
        crate::bounded(count)?;
        count += 1;
        let Some(offset) = header.offset().to_debug_info_offset(&header) else {
            continue;
        };
        let id = match header.type_() {
            UnitType::Skeleton(id) => Some(id),
            UnitType::Compilation if header.version() < 5 => parent.unit(header)?.dwo_id,
            _ => None,
        };
        if let Some(id) = id
            && skeletons.insert(id.0, offset).is_some()
        {
            return Err("duplicate split DWARF skeleton ID".into());
        }
    }
    let file = object::File::parse(bytes)?;
    let mut matched = BTreeSet::new();
    let mut scan = |dwo: &Dwarf<Reader<'data>>, expected: Option<u64>| -> Result<()> {
        let mut units = dwo.units();
        while let Some(header) = units.next()? {
            crate::bounded(count)?;
            count += 1;
            if header.version() >= 5 && !matches!(header.type_(), UnitType::SplitCompilation(_)) {
                continue;
            }
            let mut unit = dwo.unit(header)?;
            let Some(id) = unit.dwo_id.map(|id| id.0) else {
                continue;
            };
            if expected.is_some_and(|v| v != id) {
                return Err("split DWARF index and contribution IDs disagree".into());
            }
            if let Some(&offset) = skeletons.get(&id) {
                if !matched.insert(id) {
                    return Err("duplicate split DWARF contribution".into());
                }
                let skeleton = parent.unit(parent.debug_info.header_from_offset(offset)?)?;
                unit.copy_relocated_attributes(&skeleton);
                visit(id, unit.unit_ref(dwo))?;
            }
        }
        if let Some(id) = expected
            && !matched.contains(&id)
        {
            return Err("missing indexed split DWARF contribution".into());
        }
        Ok(())
    };
    if file.section_by_name(".debug_cu_index").is_some() {
        let empty = EndianReader::new(Bytes::Mapped(&[]), endian(&file));
        let package = DwarfPackage::load(sections(&file, true, &mut expanded), empty)?;
        for &id in skeletons.keys() {
            crate::analysis::checkpoint()?;
            if let Some(dwo) = package.find_cu(gimli::DwoId(id), &parent)? {
                scan(&dwo, Some(id))?;
            }
        }
    } else {
        let mut dwo = Dwarf::load(sections(&file, true, &mut expanded))?;
        dwo.make_dwo(&parent);
        scan(&dwo, None)?;
    }
    if matched.is_empty() {
        return Err("split DWARF ID does not match any skeleton unit".into());
    }
    Ok(())
}
