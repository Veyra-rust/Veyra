use super::{Cursor, Reader};
use crate::{Result, analysis::checkpoint, bounded};
use pdb2::{FallibleIterator, Rva, StringRef};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

pub(super) fn locations(
    pdb: &mut Reader,
    base: u64,
    addresses: impl Iterator<Item = u64>,
) -> Result<BTreeMap<u64, Value>> {
    let map = pdb.address_map()?;
    let mut targets = BTreeMap::<(u16, u32), Vec<u64>>::new();
    for va in addresses {
        if let Some(loc) = va
            .checked_sub(base)
            .and_then(|d| u32::try_from(d).ok())
            .and_then(|rva| Rva(rva).to_internal_offset(&map))
        {
            targets
                .entry((loc.section, loc.offset))
                .or_default()
                .push(va);
        }
    }
    let strings = pdb.string_table()?;
    let dbi = pdb.debug_information()?;
    let mut modules = dbi.modules()?;
    let mut result = BTreeMap::<u64, BTreeSet<(Arc<str>, u32, Option<u16>)>>::new();
    let mut paths = BTreeMap::<u32, Arc<str>>::new();
    let mut path_bytes = 0usize;
    let mut work = 0usize;
    while let Some(module) = modules.next()? {
        checkpoint()?;
        let m = module.info();
        if m.c13_lines_size == 0 {
            continue;
        }
        let stream = pdb
            .raw_stream(m.stream)?
            .ok_or("missing PDB module stream")?;
        let start = (m.symbols_size as usize)
            .checked_add(m.lines_size as usize)
            .ok_or("PDB stream offset overflow")?;
        let mut subsections = Cursor(
            stream
                .get(start..)
                .and_then(|s| s.get(..m.c13_lines_size as usize))
                .ok_or("truncated C13 stream")?,
        );
        let mut files = BTreeMap::new();
        let mut contributions = Vec::new();
        while !subsections.0.is_empty() {
            bounded(work)?;
            work += 1;
            let kind = subsections.u32()?;
            let len = subsections.u32()? as usize;
            let data = subsections.take(len)?;
            subsections.take((4 - len % 4) % 4)?;
            match kind {
                0xf4 => {
                    let mut checksums = Cursor(data);
                    while !checksums.0.is_empty() {
                        bounded(work)?;
                        work += 1;
                        let offset = (data.len() - checksums.0.len()) as u32;
                        let name = checksums.u32()?;
                        let size = checksums.u8()? as usize;
                        checksums.take(1 + size)?;
                        checksums.take((4 - (6 + size) % 4) % 4)?;
                        if files.insert(offset, StringRef(name)).is_some() {
                            return Err("ambiguous PDB file checksum index".into());
                        }
                    }
                }
                0xf2 => contributions.push(data),
                _ => {}
            }
        }
        for data in contributions {
            let mut chunk = Cursor(data);
            let start = chunk.u32()?;
            let section = chunk.u16()?;
            let columns = chunk.u16()? & 1 != 0;
            let size = chunk.u32()?;
            let end = start.checked_add(size).ok_or("C13 contribution overflow")?;
            if targets
                .range((section, start)..(section, end))
                .next()
                .is_none()
            {
                continue;
            }
            let mut rows = Vec::new();
            while !chunk.0.is_empty() {
                let file = chunk.u32()?;
                let count = chunk.u32()? as usize;
                let bytes = chunk
                    .u32()?
                    .checked_sub(12)
                    .ok_or("invalid C13 file block")?;
                let mut block = Cursor(chunk.take(bytes as usize)?);
                work = work.checked_add(count).ok_or("PDB line count overflow")?;
                bounded(work)?;
                let mut records =
                    Cursor(block.take(count.checked_mul(8).ok_or("C13 line count overflow")?)?);
                for _ in 0..count {
                    let off = records.u32()?;
                    let line = records.u32()? & 0x00ff_ffff;
                    let col = if columns {
                        let first = block.u16()?;
                        block.u16()?;
                        Some(first).filter(|&c| c != 0)
                    } else {
                        None
                    };
                    if off > size {
                        return Err("C13 line outside its contribution".into());
                    }
                    rows.push((start + off, file, line, col));
                }
            }
            rows.sort_unstable();
            let mut next = end;
            for i in (0..rows.len()).rev() {
                let (address, file, line, column) = rows[i];
                if i + 1 < rows.len() && rows[i + 1].0 != address {
                    next = rows[i + 1].0;
                }
                for vas in targets
                    .range((section, address)..(section, next))
                    .map(|(_, v)| v)
                {
                    let name = files.get(&file).ok_or("missing C13 file index")?;
                    let path = match paths.entry(name.0) {
                        std::collections::btree_map::Entry::Occupied(v) => v.into_mut(),
                        std::collections::btree_map::Entry::Vacant(v) => {
                            let text = name.to_string_lossy(&strings)?;
                            path_bytes += text.len();
                            if path_bytes > 32 << 20 {
                                return Err("PDB source path budget exceeded".into());
                            }
                            v.insert(Arc::from(text.as_ref()))
                        }
                    };
                    for va in vas {
                        bounded(work)?;
                        work += 1;
                        result
                            .entry(*va)
                            .or_default()
                            .insert((path.clone(), line, column));
                    }
                }
            }
        }
    }
    let mut output_bytes = 0usize;
    let mut output = BTreeMap::new();
    for (va, rows) in result {
        let mut candidates = Vec::with_capacity(rows.len());
        for (file, line, column) in rows {
            output_bytes += file.len() + 64;
            if output_bytes > 128 << 20 {
                return Err("PDB line output budget exceeded".into());
            }
            candidates.push(json!({"file":file.as_ref(),"line":line,"column":column}));
        }
        output.insert(
            va,
            if candidates.len() == 1 {
                candidates.pop().unwrap()
            } else {
                json!({"ambiguous":true,"candidates":candidates})
            },
        );
    }
    Ok(output)
}
