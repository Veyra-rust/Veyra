//! Container-supplied entry point evidence for stripped, linked images.
use crate::{
    Result, bounded,
    image::{Section, Symbol},
};
use gimli::{BaseAddresses, CieOrFde, EhFrame, RunTimeEndian, UnwindSection};
use object::{NameOrOrdinal, Object, ObjectSection};
use std::collections::BTreeMap;

pub(crate) fn exports(
    f: &object::File<'_>,
    sections: &[Section],
    starts: &mut BTreeMap<u64, String>,
    symbols: &mut Vec<Symbol>,
    source: Option<crate::macho::NameSource>,
) -> Result<()> {
    let code = code_lookup(sections);
    for (index, item) in f.exports()?.enumerate() {
        bounded(index)?;
        let e = item?;
        if let object::ExportTarget::Address { address } = e.target()
            && code(address)
        {
            let name = match e.name() {
                NameOrOrdinal::Name(s) => String::from_utf8_lossy(s).into_owned(),
                NameOrOrdinal::Ordinal(n) => format!("ordinal_{n}"),
            };
            bounded(symbols.len())?;
            // Executable-section exports are function candidates, including PE exports without COFF symbols.
            symbols.push(Symbol {
                source,
                name,
                address: Some(address),
                size: 0,
                kind: "Text".into(),
                scope: "Dynamic".into(),
                undefined: false,
                thumb: false,
            });
            starts
                .entry(address)
                .or_insert_with(|| "executable export (inferred)".into());
        }
    }
    Ok(())
}
pub(crate) fn linked(
    f: &object::File<'_>,
    sections: &[Section],
    starts: &mut BTreeMap<u64, String>,
) -> Result<()> {
    let code = code_lookup(sections);
    if let object::File::Pe64(pe) = f
        && f.architecture() == object::Architecture::X86_64
        && let Some(d) = pe.data_directory(3)
    {
        let data = d.data(pe.data(), &pe.section_table())?;
        let (rows, tail) = data.as_chunks::<12>();
        if !tail.is_empty() {
            return Err("partial PE runtime function entry".into());
        }
        for r in rows {
            bounded(starts.len())?;
            let rva = u32::from_le_bytes(r[..4].try_into()?);
            if rva != 0 {
                let a = pe
                    .relative_address_base()
                    .checked_add(rva as u64)
                    .ok_or("PE address overflow")?;
                starts
                    .entry(a)
                    .or_insert_with(|| "PE exception directory".into());
            }
        }
    }
    if let Some(s) = f.section_by_name(".eh_frame") {
        let end = if f.is_little_endian() {
            RunTimeEndian::Little
        } else {
            RunTimeEndian::Big
        };
        let mut unwind = EhFrame::new(s.data()?, end);
        unwind.set_address_size(if f.is_64() { 8 } else { 4 });
        let mut bases = BaseAddresses::default().set_eh_frame(s.address());
        if let Some(text) = f.section_by_name(".text") {
            bases = bases.set_text(text.address())
        }
        if let Some(got) = f.section_by_name(".got") {
            bases = bases.set_got(got.address())
        }
        let mut entries = unwind.entries(&bases);
        while let Some(e) = entries.next()? {
            if let CieOrFde::Fde(partial) = e {
                let fde = partial.parse(EhFrame::cie_from_offset)?;
                bounded(starts.len())?;
                if code(fde.initial_address()) {
                    starts
                        .entry(fde.initial_address())
                        .or_insert_with(|| "DWARF FDE".into());
                }
            }
        }
    }
    Ok(())
}

fn code_lookup(sections: &[Section]) -> impl Fn(u64) -> bool + '_ {
    let mut executable: Vec<_> = sections.iter().filter(|s| s.executable).collect();
    executable.sort_by_key(|s| s.address);
    move |a: u64| {
        executable
            .partition_point(|s| s.address <= a)
            .checked_sub(1)
            .is_some_and(|n| a - executable[n].address < executable[n].size)
    }
}
