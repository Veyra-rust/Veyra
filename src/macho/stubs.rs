//! Join a local stub to its undefined nlist without following executable code.
use crate::{
    decode::{Flow, Instruction},
    image::Image,
};
use object::{
    Endianness, Object, ObjectSection, SymbolIndex,
    macho::*,
    read::macho::{MachHeader, MachOFile, Nlist, Section},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ImportStub {
    pub address: u64,
    pub section: String,
    pub indirect_index: u64,
    pub symbol_index: Option<u32>,
    pub symbol: Option<String>,
    pub library_ordinal: Option<u8>,
    pub library: Option<String>,
}

pub(crate) struct Table {
    sections: BTreeMap<usize, (u32, u32)>,
    pointers: BTreeMap<usize, u32>,
    symtab: Option<SymtabCommand<Endianness>>,
    dysymtab: Option<DysymtabCommand<Endianness>>,
    two_level: bool,
    libraries: Vec<Option<String>>,
    endian: Endianness,
}

impl Table {
    pub(crate) fn read(image: &Image) -> Option<Self> {
        match image.object().ok()? {
            object::File::MachO32(m) => Self::from_file(&m),
            object::File::MachO64(m) => Self::from_file(&m),
            _ => None,
        }
    }
    fn from_file<M: MachHeader<Endian = Endianness>>(file: &MachOFile<'_, M>) -> Option<Self> {
        let endian = file.endian();
        let sections = file
            .sections()
            .filter_map(|s| {
                let section = s.macho_section();
                (section.section_type(endian) == S_SYMBOL_STUBS).then(|| {
                    (
                        s.index().0,
                        (section.reserved1(endian), section.reserved2(endian)),
                    )
                })
            })
            .collect::<BTreeMap<_, _>>();
        let pointers = file
            .sections()
            .filter_map(|s| {
                let section = s.macho_section();
                matches!(
                    section.section_type(endian),
                    S_LAZY_SYMBOL_POINTERS | S_NON_LAZY_SYMBOL_POINTERS
                )
                .then(|| (s.index().0, section.reserved1(endian)))
            })
            .collect::<BTreeMap<_, _>>();
        if sections.is_empty() && pointers.is_empty() {
            return None;
        }
        let mut table = Self {
            sections,
            pointers,
            endian,
            two_level: file.macho_header().flags(endian).contains(MH_TWOLEVEL),
            symtab: None,
            dysymtab: None,
            libraries: Vec::new(),
        };
        let mut commands = file.macho_load_commands().ok()?;
        while let Ok(Some(cmd)) = commands.next() {
            match cmd.cmd() {
                LC_SYMTAB => table.symtab = cmd.data().ok().copied(),
                LC_DYSYMTAB => table.dysymtab = cmd.data().ok().copied(),
                _ => match cmd.dylib() {
                    Ok(None) => (),
                    dylib if table.libraries.len() < 254 => {
                        let name = dylib
                            .ok()
                            .flatten()
                            .and_then(|d| cmd.string(endian, d.dylib.name).ok())
                            .and_then(|bytes| std::str::from_utf8(bytes).ok());
                        table.libraries.push(name.map(str::to_owned));
                    }
                    _ => (),
                },
            }
        }
        Some(table)
    }

    pub(crate) fn lookup(&self, image: &Image, target: u64) -> Option<ImportStub> {
        let (section, _) = image.code(target)?;
        let &(start, stride) = self.sections.get(&section.index)?;
        self.entry(image, section, target, start, stride)
    }

    pub(crate) fn pointer(&self, image: &Image, target: u64) -> Option<ImportStub> {
        let section = image.sections.iter().find(|s| {
            target
                .checked_sub(s.address)
                .is_some_and(|off| off < s.file_size)
                && self.pointers.contains_key(&s.index)
        })?;
        self.entry(
            image,
            section,
            target,
            self.pointers[&section.index],
            u32::from(image.header.bits) / 8,
        )
    }

    fn entry(
        &self,
        image: &Image,
        section: &crate::image::Section,
        target: u64,
        start: u32,
        stride: u32,
    ) -> Option<ImportStub> {
        let offset = target.checked_sub(section.address)?;
        let stride = u64::from(stride);
        if stride == 0
            || !offset.is_multiple_of(stride)
            || offset.checked_add(stride)? > section.file_size.min(section.size)
        {
            return None;
        }
        let indirect_index = u64::from(start) + offset / stride;
        let mut stub = ImportStub {
            address: target,
            section: section.name.clone(),
            indirect_index,
            symbol_index: None,
            symbol: None,
            library: None,
            library_ordinal: None,
        };
        if image.header.bits == 64 {
            self.resolve::<MachHeader64<_>>(image.data(), &mut stub);
        } else {
            self.resolve::<MachHeader32<_>>(image.data(), &mut stub);
        }
        Some(stub)
    }

    fn resolve<M: MachHeader<Endian = Endianness>>(
        &self,
        data: &[u8],
        stub: &mut ImportStub,
    ) -> Option<()> {
        let endian = self.endian;
        let table = self
            .dysymtab
            .as_ref()?
            .indirect_symbols(endian, data)
            .ok()?;
        let index = table
            .get(usize::try_from(stub.indirect_index).ok()?)?
            .get(endian)
            .index()?;
        stub.symbol_index = Some(index);
        let syms = self.symtab.as_ref()?.symbols::<M, _>(endian, data).ok()?;
        let n = syms.symbol(SymbolIndex(index as usize)).ok()?;
        if !n.is_undefined() || !n.n_type().contains(N_EXT) {
            return None;
        }
        let symbol = std::str::from_utf8(syms.symbol_name(endian, n).ok()?).ok()?;
        if symbol.is_empty() {
            return None;
        }
        stub.symbol = Some(symbol.to_owned());
        if self.two_level {
            let ordinal = n.library_ordinal(endian).0;
            stub.library_ordinal = Some(ordinal);
            // 254 is a library ordinal only in old images with 254 dependencies.
            if (1..=254).contains(&ordinal) {
                stub.library = self.libraries.get(usize::from(ordinal) - 1)?.clone();
            }
        }
        Some(())
    }
}

pub(crate) fn call(image: &Image, i: &Instruction) -> Option<ImportStub> {
    if i.flow != Flow::Call
        || i.relocation.is_some()
        || image.header.format != "MachO"
        || image.header.kind == "Relocatable"
    {
        return None;
    }
    image.import_stub(i.target?)
}
