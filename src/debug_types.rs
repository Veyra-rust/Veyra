//! Source types and declarations recorded by linked DWARF compilation units.
use crate::{Result, dwarf, image::Image};
use gimli::{AttributeValue, DebuggingInformationEntry, UnitRef, constants::*};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

type Die<'a> = DebuggingInformationEntry<dwarf::Reader<'a>>;
type Unit<'a, 'b> = UnitRef<'a, dwarf::Reader<'b>>;

#[derive(Serialize)]
struct Record {
    offset: usize,
    kind: &'static str,
    name: Option<String>,
    type_offset: Option<usize>,
    byte_size: Option<u64>,
    #[serde(flatten)]
    attributes: BTreeMap<&'static str, Value>,
    #[serde(skip)]
    inherited: Vec<usize>,
    #[serde(skip)]
    children: Vec<usize>,
}

fn ref_offset(
    unit: Unit<'_, '_>,
    value: Option<AttributeValue<dwarf::Reader<'_>>>,
) -> Option<usize> {
    match value? {
        AttributeValue::UnitRef(offset) => Some(offset.to_debug_info_offset(&unit.header)?.0),
        AttributeValue::DebugInfoRef(offset) => Some(offset.0),
        _ => None,
    }
}

#[derive(Default)]
struct Budget {
    visited: usize,
    name_bytes: usize,
}

#[derive(Default)]
pub(crate) struct Index {
    records: BTreeMap<usize, Record>,
    selected: Vec<usize>,
}

impl Index {
    pub fn read(image: &Image, address: Option<u64>) -> Result<Self> {
        let dwarf = dwarf::load(image)?;
        let mut units = dwarf.units();
        let mut index = Self::default();
        let mut budget = Budget::default();
        let mut count = 0;
        while let Some(header) = units.next()? {
            crate::bounded(count)?;
            count += 1;
            let unit = dwarf.unit(header)?;
            index.read_unit(unit.unit_ref(&dwarf), address, &mut budget)?;
        }
        Ok(index)
    }

    pub fn split(image: &Image, bytes: &[u8], address: Option<u64>) -> Result<Value> {
        let mut rows = Vec::new();
        let mut budget = Budget::default();
        dwarf::visit_split(image, bytes, |id, unit| {
            let mut index = Self::default();
            index.read_unit(unit, address, &mut budget)?;
            let dwo_id = format!("{id:016x}");
            for mut row in index.rows(address) {
                row["dwo_id"] = json!(dwo_id);
                rows.push(row);
            }
            Ok(())
        })?;
        Ok(Value::Array(rows))
    }

    fn read_unit(
        &mut self,
        unit: Unit<'_, '_>,
        address: Option<u64>,
        budget: &mut Budget,
    ) -> Result<()> {
        let mut parents = Vec::new();
        let mut entries = unit.entries();
        while let Some(entry) = entries.next_dfs()? {
            crate::bounded(budget.visited)?;
            budget.visited += 1;
            let depth = usize::try_from(entry.depth())?;
            if depth > 2048 || depth > parents.len() {
                return Err("invalid or excessive DWARF nesting".into());
            }
            parents.truncate(depth);
            let parent = parents.last().copied().flatten();
            let tag = entry.tag();
            let kind = tag
                .static_string()
                .unwrap_or("")
                .trim_start_matches("DW_TAG_");
            if !(kind.ends_with("_type")
                || [
                    DW_TAG_typedef,
                    DW_TAG_subprogram,
                    DW_TAG_formal_parameter,
                    DW_TAG_unspecified_parameters,
                    DW_TAG_member,
                    DW_TAG_inheritance,
                    DW_TAG_enumerator,
                ]
                .contains(&tag))
            {
                parents.push(None);
                continue;
            }
            let Some(offset) = entry
                .offset()
                .to_debug_info_offset(&unit.header)
                .map(|o| o.0)
            else {
                parents.push(None);
                continue;
            };
            let record = Self::record(unit, entry, offset, kind, &mut budget.name_bytes)?;
            if tag == DW_TAG_subprogram
                && let Some(pc) = address
            {
                let mut ranges = unit.die_ranges(entry)?;
                while let Some(range) = ranges.next()? {
                    if (range.begin..range.end).contains(&pc) {
                        self.selected.push(offset);
                        break;
                    }
                }
            }
            self.records.insert(offset, record);
            if let Some(node) = parent.and_then(|p| self.records.get_mut(&p)) {
                node.children.push(offset);
            }
            parents.push(Some(offset));
        }
        Ok(())
    }

    fn record<'data>(
        unit: Unit<'_, 'data>,
        e: &Die<'data>,
        offset: usize,
        kind: &'static str,
        name_bytes: &mut usize,
    ) -> Result<Record> {
        let name = match e.attr_value(DW_AT_name) {
            Some(v) => {
                let text = unit.attr_string(v)?;
                *name_bytes = name_bytes
                    .checked_add(text.bytes().len())
                    .ok_or("DWARF name size overflow")?;
                if *name_bytes > 64 << 20 {
                    return Err("DWARF name budget exceeded".into());
                }
                Some(String::from_utf8_lossy(text.bytes()).into_owned())
            }
            None => None,
        };
        let mut attributes = BTreeMap::new();
        for (attr, key) in [
            (DW_AT_data_member_location, "member_offset"),
            (DW_AT_data_bit_offset, "data_bit_offset"),
            (DW_AT_bit_size, "bit_size"),
            (DW_AT_bit_offset, "bit_offset"),
            (DW_AT_count, "count"),
            (DW_AT_upper_bound, "upper_bound"),
            (DW_AT_lower_bound, "lower_bound"),
            (DW_AT_const_value, "constant"),
        ] {
            if let Some(value) = e.attr_value(attr) {
                let number = match value {
                    AttributeValue::Sdata(n) => Some(json!(n)),
                    _ => value.udata_value().map(|n| json!(n)),
                };
                attributes.insert(key, number.unwrap_or(Value::Null));
            }
        }
        if let Some(AttributeValue::Encoding(enc)) = e.attr_value(DW_AT_encoding) {
            attributes.insert("encoding", json!(enc.static_string()));
        }
        let ty = e.attr_value(DW_AT_type);
        if let Some(AttributeValue::DebugTypesRef(sig)) = &ty {
            attributes.insert("type_signature", json!(sig.0));
        }
        Ok(Record {
            offset,
            kind,
            name,
            type_offset: ref_offset(unit, ty),
            byte_size: e.attr_value(DW_AT_byte_size).and_then(|v| v.udata_value()),
            attributes,
            children: vec![],
            inherited: [
                ref_offset(unit, e.attr_value(DW_AT_abstract_origin)),
                ref_offset(unit, e.attr_value(DW_AT_specification)),
            ]
            .into_iter()
            .flatten()
            .collect(),
        })
    }

    fn lineage(&self, id: usize) -> Vec<&Record> {
        let mut chain = vec![];
        let mut visited = BTreeSet::new();
        let mut pending = vec![id];
        while let Some(next) = pending.pop() {
            if chain.len() >= 32 || !visited.insert(next) {
                continue;
            }
            if let Some(record) = self.records.get(&next) {
                chain.push(record);
                pending.extend(record.inherited.iter().rev());
            }
        }
        chain
    }

    fn type_name(&self, id: usize, depth: usize) -> Option<String> {
        let r = self.records.get(&id)?;
        if let Some(n) = &r.name {
            return Some(n.clone());
        }
        if depth >= 24 {
            return None;
        }
        let base = match r.type_offset {
            Some(id) => self.type_name(id, depth + 1)?,
            None if r.kind == "pointer_type" => "void".into(),
            None => return None,
        };
        Some(match r.kind {
            "pointer_type" => format!("{base} *"),
            "reference_type" => format!("{base} &"),
            "rvalue_reference_type" => format!("{base} &&"),
            "const_type" => format!("{base} const"),
            "volatile_type" => format!("{base} volatile"),
            "restrict_type" => format!("{base} restrict"),
            _ => return None,
        })
    }

    pub fn rows(&self, address: Option<u64>) -> Vec<Value> {
        if address.is_some() {
            self.signatures()
        } else {
            self.catalog()
        }
    }

    fn catalog(&self) -> Vec<Value> {
        self.records
            .values()
            .filter(|r| r.kind.ends_with("_type") || r.kind == "typedef")
            .map(|r| {
                let mut item = json!(r);
                item["children"] = json!(
                    r.children
                        .iter()
                        .filter_map(|id| self.records.get(id))
                        .collect::<Vec<_>>()
                );
                item
            })
            .collect()
    }

    fn declared_value(&self, chain: &[&Record]) -> Value {
        let ty = chain.iter().find_map(|r| r.type_offset);
        json!({"name":chain.iter().find_map(|r| r.name.as_ref()),"type_offset":ty,
            "type_name":ty.and_then(|id| self.type_name(id,0))})
    }

    fn signatures(&self) -> Vec<Value> {
        self.selected
            .iter()
            .map(|&id| {
                let chain = self.lineage(id);
                let mut item = self.declared_value(&chain);
                let has_params = |r: &&Record| {
                    r.children.iter().any(|id| {
                        self.records.get(id).is_some_and(|c| {
                            matches!(c.kind, "formal_parameter" | "unspecified_parameters")
                        })
                    })
                };
                let params = chain
                    .iter()
                    .copied()
                    .find(has_params)
                    .into_iter()
                    .flat_map(|r| &r.children)
                    .filter_map(|id| self.records.get(id))
                    .filter(|r| r.kind == "formal_parameter")
                    .map(|r| self.declared_value(&self.lineage(r.offset)))
                    .collect::<Vec<_>>();
                item["parameters"] = json!(params);
                item["variadic"] = json!(chain.iter().flat_map(|r| &r.children).any(|id| {
                    self.records
                        .get(id)
                        .is_some_and(|c| c.kind == "unspecified_parameters")
                }));
                item["offset"] = json!(id);
                item["provenance"] = json!("DWARF subprogram address range");
                item
            })
            .collect()
    }
}
