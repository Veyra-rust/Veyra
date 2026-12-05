//! Identity-checked Windows CodeView companions.
mod lines;
mod types;

use crate::{
    Result,
    analysis::checkpoint,
    bounded,
    image::{Image, InputMode, map_file},
};
use memmap2::Mmap;
use object::Object;
use pdb2::{FallibleIterator, PDB, Rva, Source, SourceSlice, SourceView, StreamIndex, SymbolData};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    ops::Range,
    path::Path,
    sync::Arc,
};

#[derive(Debug)]
struct SourceBytes {
    bytes: Arc<Mmap>,
    remaining: usize,
}
#[derive(Debug)]
enum View {
    Mapped(Arc<Mmap>, Range<usize>),
    Owned(Vec<u8>),
}
impl SourceView<'_> for View {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Mapped(bytes, range) => &bytes[range.clone()],
            Self::Owned(bytes) => bytes,
        }
    }
}
impl<'a> Source<'a> for SourceBytes {
    fn view(&mut self, pages: &[SourceSlice]) -> io::Result<Box<dyn SourceView<'a> + Send + Sync>> {
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid or oversized PDB stream",
            )
        };
        let span = |p: &SourceSlice| {
            let start = usize::try_from(p.offset).ok()?;
            self.bytes.get(start..start.checked_add(p.size)?)
        };
        let mut len = 0usize;
        for p in pages {
            len = len
                .checked_add(span(p).ok_or_else(invalid)?.len())
                .ok_or_else(invalid)?;
        }
        if len > 128 << 20 || len > self.remaining {
            return Err(invalid());
        }
        self.remaining -= len;
        if let [p] = pages {
            let start = usize::try_from(p.offset).map_err(|_| invalid())?;
            return Ok(Box::new(View::Mapped(
                self.bytes.clone(),
                start..start + len,
            )));
        }
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(len).map_err(|_| invalid())?;
        for p in pages {
            bytes.extend_from_slice(span(p).ok_or_else(invalid)?);
        }
        Ok(Box::new(View::Owned(bytes)))
    }
}
type Reader = PDB<'static, SourceBytes>;

pub(crate) struct Companion {
    map: Arc<Mmap>,
    base: u64,
}
impl Companion {
    pub fn open(image: &Image, path: &Path, mode: InputMode) -> Result<Self> {
        let obj = image.object()?;
        let record = obj
            .pdb_info()?
            .ok_or("PE has no CodeView identity for a PDB companion")?;
        let file = Self {
            map: Arc::new(map_file(path, mode)?),
            base: obj.relative_address_base(),
        };
        let mut pdb = file.reader()?;
        let info = pdb.pdb_information()?;
        let dbi = pdb.debug_information()?;
        let age_matches = dbi
            .age()
            .map_or(info.age >= record.age(), |age| age == record.age());
        if info.guid.to_bytes_le() != record.guid() || !age_matches {
            return Err("PDB GUID or age does not match the image".into());
        }
        Ok(file)
    }
    fn reader(&self) -> Result<Reader> {
        Ok(PDB::open(SourceBytes {
            bytes: self.map.clone(),
            remaining: 512 << 20,
        })?)
    }
    pub fn locations(&self, addresses: impl Iterator<Item = u64>) -> Result<BTreeMap<u64, Value>> {
        lines::locations(&mut self.reader()?, self.base, addresses)
    }
    pub fn resolve(&self, name: &str) -> Result<u64> {
        let mut pdb = self.reader()?;
        let map = pdb.address_map()?;
        let dbi = pdb.debug_information()?;
        let mut modules = dbi.modules()?;
        let mut found = BTreeSet::new();
        let mut count = 0;
        while let Some(module) = modules.next()? {
            checkpoint()?;
            let Some(info) = pdb.module_info(&module)? else {
                continue;
            };
            let mut symbols = info.symbols()?;
            while let Some(symbol) = symbols.next()? {
                bounded(count)?;
                count += 1;
                if let Some(proc) = procedure(&symbol)?
                    && proc.name.as_bytes() == name.as_bytes()
                    && let Some(va) = proc
                        .offset
                        .to_rva(&map)
                        .and_then(|r| self.base.checked_add(u64::from(r.0)))
                {
                    found.insert(va);
                }
            }
        }
        match found.len() {
            0 => Err(format!("unknown PDB procedure {name}").into()),
            1 => Ok(*found.first().unwrap()),
            _ => Err(format!("ambiguous PDB procedure {name}, use an address").into()),
        }
    }
    pub fn declarations(&self, address: Option<u64>) -> Result<Value> {
        let mut pdb = self.reader()?;
        let stream = pdb
            .raw_stream(StreamIndex(2))?
            .ok_or("missing PDB type stream")?;
        let types = types::Table::read(&stream)?;
        let Some(address) = address else {
            return types.catalog();
        };
        let map = pdb.address_map()?;
        let target = address
            .checked_sub(self.base)
            .and_then(|v| u32::try_from(v).ok())
            .and_then(|rva| Rva(rva).to_internal_offset(&map));
        let Some(target) = target else {
            return Ok(json!([]));
        };
        let dbi = pdb.debug_information()?;
        let mut modules = dbi.modules()?;
        let mut results = Vec::new();
        let mut count = 0;
        while let Some(module) = modules.next()? {
            checkpoint()?;
            let Some(info) = pdb.module_info(&module)? else {
                continue;
            };
            let mut symbols = info.symbols()?;
            while let Some(symbol) = symbols.next()? {
                bounded(count)?;
                count += 1;
                let Some(proc) = procedure(&symbol)? else {
                    continue;
                };
                if proc.offset.section != target.section
                    || !target
                        .offset
                        .checked_sub(proc.offset.offset)
                        .is_some_and(|off| off < proc.len)
                {
                    continue;
                }
                let mut ty = proc.type_index.0;
                if matches!(symbol.raw_kind(), 0x1146 | 0x1147 | 0x1156) {
                    let ipi = pdb
                        .raw_stream(StreamIndex(4))?
                        .ok_or("missing PDB ID stream")?;
                    ty = types::Table::read(&ipi)?.function_id(ty)?;
                }
                let mut locals = Vec::new();
                let mut children = info.symbols_at(symbol.index())?;
                children.next()?;
                let mut depth = 0usize;
                while let Some(child) = children.next()? {
                    bounded(count)?;
                    count += 1;
                    if child.index().0 >= proc.end.0 {
                        break;
                    }
                    if depth == 0
                        && child.raw_kind() == 0x113e
                        && let SymbolData::Local(var) = child.parse()?
                    {
                        locals.push((
                            var.type_index.0,
                            var.name.to_string().into_owned(),
                            var.flags.isparam,
                        ));
                    }
                    if child.starts_scope() {
                        depth += 1;
                    }
                    if child.ends_scope() {
                        depth = depth.saturating_sub(1);
                    }
                }
                let mut row = types.signature(ty, &locals)?;
                row["name"] = json!(proc.name.to_string());
                row["address"] = json!(
                    proc.offset
                        .to_rva(&map)
                        .and_then(|r| self.base.checked_add(u64::from(r.0)))
                );
                row["provenance"] = json!("PDB procedure symbol and CodeView type record");
                results.push(row);
            }
        }
        Ok(Value::Array(results))
    }
}

fn procedure<'a>(symbol: &pdb2::Symbol<'a>) -> Result<Option<pdb2::ProcedureSymbol<'a>>> {
    // Local/global procedure records, including the older counted names and IPI variants.
    if matches!(
        symbol.raw_kind(),
        0x100a | 0x100b | 0x110f | 0x1110 | 0x1146 | 0x1147 | 0x1155 | 0x1156
    ) && let SymbolData::Procedure(proc) = symbol.parse()?
    {
        return Ok(Some(proc));
    }
    Ok(None)
}

#[derive(Clone, Copy)]
struct Cursor<'a>(&'a [u8]);
impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (bytes, rest) = self
            .0
            .split_at_checked(n)
            .ok_or("truncated CodeView record")?;
        self.0 = rest;
        Ok(bytes)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into()?))
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into()?))
    }
    fn string(&mut self) -> Result<String> {
        let len = self
            .0
            .iter()
            .position(|&b| b == 0)
            .ok_or("unterminated CodeView name")?;
        Ok(String::from_utf8_lossy(&self.take(len + 1)?[..len]).into_owned())
    }
}
