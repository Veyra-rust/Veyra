//! Bounded random access to modern length-prefixed CodeView TPI/IPI records.
use super::Cursor;
use crate::{Result, bounded};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

const MODIFIER: u16 = 0x1001;
const POINTER: u16 = 0x1002;
const PROCEDURE: u16 = 0x1008;
const MFUNCTION: u16 = 0x1009;
const ARGLIST: u16 = 0x1201;
const FIELDLIST: u16 = 0x1203;
const BITFIELD: u16 = 0x1205;
const ARRAY: u16 = 0x1503;
const CLASS: u16 = 0x1504;
const STRUCT: u16 = 0x1505;
const UNION: u16 = 0x1506;
const ENUM: u16 = 0x1507;
const ALIAS: u16 = 0x150a;

pub(super) struct Table<'a> {
    records: Vec<&'a [u8]>,
    first: u32,
}
impl<'a> Table<'a> {
    pub fn read(bytes: &'a [u8]) -> Result<Self> {
        if bytes.is_empty() {
            return Ok(Self {
                records: Vec::new(),
                first: 0x1000,
            });
        }
        let mut header = Cursor(bytes);
        header.u32()?;
        let size = header.u32()? as usize;
        let first = header.u32()?;
        let end = header.u32()?;
        let count = end.checked_sub(first).ok_or("invalid PDB type range")? as usize;
        bounded(count)?;
        let len = header.u32()? as usize;
        if size < 56 || first < 0x1000 || count > len / 4 {
            return Err("invalid PDB type header".into());
        }
        let mut data = Cursor(
            bytes
                .get(size..)
                .and_then(|s| s.get(..len))
                .ok_or("short PDB type stream")?,
        );
        let mut records = Vec::with_capacity(count);
        while !data.0.is_empty() {
            bounded(records.len())?;
            let len = data.u16()? as usize;
            if len < 2 || records.len() >= count {
                return Err("invalid CodeView type record count or length".into());
            }
            records.push(data.take(len)?);
        }
        if records.len() != count {
            return Err("PDB type record count mismatch".into());
        }
        Ok(Self { first, records })
    }
    fn get(&self, id: u32) -> Result<(u16, Cursor<'a>)> {
        let off = id
            .checked_sub(self.first)
            .ok_or("invalid CodeView type reference")?;
        let mut record = Cursor(
            self.records
                .get(off as usize)
                .ok_or("missing CodeView type reference")?,
        );
        Ok((record.u16()?, record))
    }
    pub fn function_id(&self, id: u32) -> Result<u32> {
        let (kind, mut row) = self.get(id)?;
        if !matches!(kind, 0x1601 | 0x1602) {
            return Err("CodeView procedure ID has no function type".into());
        }
        row.u32()?;
        row.u32()
    }
    fn name(&self, id: u32, depth: usize) -> Result<Option<String>> {
        if id < 0x1000 {
            return Ok(primitive(id));
        }
        if depth >= 48 {
            return Ok(None);
        }
        let (kind, mut row) = self.get(id)?;
        Ok(match kind {
            CLASS | STRUCT | UNION | ENUM => Some(aggregate(kind, row)?.name),
            ALIAS => {
                row.u32()?;
                Some(row.string()?)
            }
            MODIFIER => {
                let ty = row.u32()?;
                let attrs = row.u16()?;
                self.name(ty, depth + 1)?.map(|mut n| {
                    for (mask, q) in [(1, " const"), (2, " volatile"), (4, " unaligned")] {
                        if attrs & mask != 0 {
                            n.push_str(q)
                        }
                    }
                    n
                })
            }
            POINTER => {
                let ty = row.u32()?;
                let attrs = row.u32()?;
                let suffix = match (attrs >> 5) & 7 {
                    0 => " *",
                    1 => " &",
                    4 => " &&",
                    _ => return Ok(None),
                };
                self.name(ty, depth + 1)?.map(|mut n| {
                    n.push_str(suffix);
                    if attrs & 0x400 != 0 {
                        n.push_str(" const")
                    }
                    if attrs & 0x200 != 0 {
                        n.push_str(" volatile")
                    }
                    n
                })
            }
            _ => None,
        })
    }
    fn members(&self, mut id: u32, work: &mut usize) -> Result<Vec<Value>> {
        let mut out = Vec::new();
        let mut bytes = 0usize;
        let mut seen = BTreeSet::new();
        while id != 0 {
            if !seen.insert(id) {
                return Err("cyclic CodeView field list".into());
            }
            let (kind, mut fields) = self.get(id)?;
            if kind != FIELDLIST {
                return Err("invalid CodeView field list reference".into());
            }
            id = 0;
            while !fields.0.is_empty() {
                bounded(*work)?;
                *work += 1;
                if fields.0[0] >= 0xf0 {
                    let pad = (fields.0[0] & 15) as usize;
                    if pad == 0 {
                        return Err("invalid CodeView padding".into());
                    }
                    fields.take(pad)?;
                    continue;
                }
                let leaf = fields.u16()?;
                match leaf {
                    0x1404 => {
                        fields.u16()?;
                        id = fields.u32()?;
                        break;
                    }
                    0x1502 => {
                        let attributes = fields.u16()?;
                        let value = number(&mut fields)?;
                        out.push(json!({"kind":"enumerator","name":fields.string()?,"constant":value,"attributes":attributes}));
                    }
                    0x150d | 0x1400 | 0x150e | 0x1510 => {
                        let attrs = fields.u16()?;
                        let ty = fields.u32()?;
                        let mut field = json!({"type_index":ty,"type_name":self.name(ty,0)?,"attributes":attrs});
                        field["kind"] = json!(match leaf {
                            0x150d => "member",
                            0x1400 => "base_class",
                            0x150e => "static_member",
                            _ => "nested_type",
                        });
                        if matches!(leaf, 0x150d | 0x1400) {
                            field["member_offset"] = json!(number(&mut fields)?);
                        }
                        if leaf != 0x1400 {
                            field["name"] = json!(fields.string()?);
                        }
                        out.push(field);
                    }
                    // Without a length for an unrecognized nested leaf, the next field boundary is unknown.
                    other => {
                        out.push(json!({"kind":"unresolved_fields","leaf":other}));
                        break;
                    }
                }
                if let Some(field) = out.last() {
                    account(&mut bytes, field)?;
                }
            }
        }
        Ok(out)
    }
    pub fn catalog(&self) -> Result<Value> {
        let mut out = Vec::new();
        let mut work = 0usize;
        let mut output_bytes = 0usize;
        for i in 0..self.records.len() {
            bounded(i)?;
            let id = self.first + i as u32;
            let (kind, mut row) = self.get(id)?;
            let mut item = match kind {
                CLASS | STRUCT | UNION | ENUM => {
                    let a = aggregate(kind, row)?;
                    let forward = a.attrs & 0x80 != 0;
                    json!({"kind":match kind {STRUCT=>"structure_type",CLASS=>"class_type",UNION=>"union_type",_=>"enumeration_type"},
                        "name":a.name,"forward_reference":forward,"byte_size":a.size.filter(|_|!forward),
                        "underlying_type":a.underlying,"children":self.members(a.fields,&mut work)?})
                }
                POINTER | MODIFIER | ALIAS => {
                    let ty = row.u32()?;
                    let mut v = json!({"kind":match kind {POINTER=>"pointer_type",MODIFIER=>"modifier_type",_=>"typedef"},
                        "type_index":ty,"name":self.name(id,0)?});
                    if kind == POINTER {
                        let attr = row.u32()?;
                        v["attributes"] = json!(attr);
                        v["byte_size"] = json!((attr >> 13) & 0x3f);
                    }
                    if kind == MODIFIER {
                        v["attributes"] = json!(row.u16()?);
                    }
                    v
                }
                ARRAY => {
                    let elem = row.u32()?;
                    let index = row.u32()?;
                    let size = number(&mut row)?;
                    json!({"kind":"array_type","element_type":elem,"index_type":index,"byte_size":size,"name":row.string()?})
                }
                BITFIELD => {
                    json!({"kind":"bitfield","underlying_type":row.u32()?,"bit_size":row.u8()?,"bit_offset":row.u8()?})
                }
                ARGLIST | FIELDLIST => continue,
                PROCEDURE | MFUNCTION => self.signature(id, &[])?,
                _ => json!({"kind":"unresolved_type","leaf":kind}),
            };
            item["index"] = json!(id);
            item["provenance"] = json!("PDB CodeView TPI");
            // Bound aggregate expansion even when many declarations share one large field list.
            account(&mut output_bytes, &item)?;
            out.push(item);
        }
        Ok(Value::Array(out))
    }
    pub fn signature(&self, id: u32, locals: &[(u32, String, bool)]) -> Result<Value> {
        if id == 0 {
            return Ok(json!({"kind":"procedure","type_index":0,"unresolved":"no recorded type"}));
        }
        let (kind, mut row) = self.get(id)?;
        if !matches!(kind, PROCEDURE | MFUNCTION) {
            return Ok(
                json!({"kind":"procedure","type_index":id,"unresolved":"unsupported function type"}),
            );
        }
        let ret = row.u32()?;
        let class = if kind == MFUNCTION {
            Some([row.u32()?, row.u32()?])
        } else {
            None
        };
        let convention = row.u8()?;
        let attrs = row.u8()?;
        let declared = row.u16()?;
        let (args, mut list) = self.get(row.u32()?)?;
        if args != ARGLIST {
            return Err("invalid CodeView argument list".into());
        }
        let n = list.u32()? as usize;
        if n > list.0.len() / 4 {
            return Err("truncated CodeView argument list".into());
        }
        let mut ids = Vec::with_capacity(n);
        for _ in 0..n {
            ids.push(list.u32()?);
        }
        let variadic = ids.last() == Some(&0);
        if variadic {
            ids.pop();
        }
        let mut params = Vec::new();
        let mut occurrences = BTreeSet::new();
        let mut repeated = BTreeSet::new();
        for ty in &ids {
            if !occurrences.insert(ty) {
                repeated.insert(ty);
            }
        }
        let mut names = BTreeMap::new();
        for (ty, name, _) in locals.iter().filter(|l| l.2) {
            names
                .entry(ty)
                .and_modify(|v| *v = None)
                .or_insert(Some(name));
        }
        let mut output_bytes = 0usize;
        for &ty in &ids {
            let name = (!repeated.contains(&ty))
                .then(|| names.get(&ty).copied().flatten())
                .flatten();
            params.push(json!({"type_index":ty,"type_name":self.name(ty,0)?,"name":name}));
            account(&mut output_bytes, params.last().unwrap())?;
        }
        let vars = locals
            .iter()
            .map(|(ty, name, param)| json!({"type_index":ty,"name":name,"parameter":param}))
            .collect::<Vec<_>>();
        Ok(
            json!({"kind":"procedure","type_index":id,"return_type_index":ret,"type_name":self.name(ret,0)?,
            "calling_convention":convention,"attributes":attrs,"declared_parameter_count":declared,"parameters":params,
            "variadic":variadic,"class_and_this_types":class,"local_symbols":vars}),
        )
    }
}

fn account(bytes: &mut usize, row: &Value) -> Result<()> {
    *bytes += serde_json::to_vec(row)?.len();
    if *bytes > 128 << 20 {
        return Err("PDB type output exceeds query budget".into());
    }
    Ok(())
}
struct Aggregate {
    name: String,
    attrs: u16,
    fields: u32,
    size: Option<u64>,
    underlying: Option<u32>,
}
fn aggregate(kind: u16, mut r: Cursor<'_>) -> Result<Aggregate> {
    r.u16()?;
    let attrs = r.u16()?;
    let underlying = if kind == ENUM { Some(r.u32()?) } else { None };
    let fields = r.u32()?;
    if matches!(kind, CLASS | STRUCT) {
        r.take(8)?;
    }
    let size = if kind == ENUM {
        None
    } else {
        Some(u64::try_from(number(&mut r)?).map_err(|_| "invalid UDT byte size")?)
    };
    Ok(Aggregate {
        name: r.string()?,
        attrs,
        fields,
        size,
        underlying,
    })
}
fn number(r: &mut Cursor<'_>) -> Result<i128> {
    Ok(match r.u16()? {
        n if n < 0x8000 => i128::from(n),
        0x8000 => i128::from(r.u8()? as i8),
        0x8001 => i128::from(r.u16()? as i16),
        0x8002 => i128::from(r.u16()?),
        0x8003 => i128::from(r.u32()? as i32),
        0x8004 => i128::from(r.u32()?),
        0x8009 => i128::from(i64::from_le_bytes(r.take(8)?.try_into()?)),
        0x800a => i128::from(u64::from_le_bytes(r.take(8)?.try_into()?)),
        _ => return Err("unsupported CodeView numeric leaf".into()),
    })
}
fn primitive(id: u32) -> Option<String> {
    if id >> 8 > 7 {
        return None;
    }
    let name = match id & 255 {
        3 => "void",
        0x10 => "signed char",
        0x20 => "unsigned char",
        0x70 => "char",
        0x71 => "wchar_t",
        0x11 => "short",
        0x21 => "unsigned short",
        0x12 => "long",
        0x22 => "unsigned long",
        0x13 => "long long",
        0x23 => "unsigned long long",
        0x68 => "int8_t",
        0x69 => "uint8_t",
        0x72 => "int16_t",
        0x73 => "uint16_t",
        0x74 => "int",
        0x75 => "unsigned int",
        0x76 => "int64_t",
        0x77 => "uint64_t",
        0x40 => "float",
        0x41 => "double",
        0x30 => "bool",
        _ => return None,
    };
    Some(if id >> 8 == 0 {
        name.into()
    } else {
        format!("{name} *")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_table_rejects_a_truncated_record() {
        let mut stream = vec![0; 56];
        for (offset, value) in [(4, 56u32), (8, 0x1000), (12, 0x1001), (16, 4)] {
            stream[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        stream.extend_from_slice(&[8, 0, 1, 16]);
        assert!(Table::read(&stream).is_err());
    }

    #[test]
    fn cyclic_field_continuations_return_an_error() {
        let field_list = [3, 0x12, 4, 0x14, 0, 0, 0, 0x10, 0, 0];
        let table = Table {
            records: vec![&field_list],
            first: 0x1000,
        };
        assert!(
            table
                .members(0x1000, &mut 0)
                .unwrap_err()
                .to_string()
                .contains("cyclic")
        );
    }
}
