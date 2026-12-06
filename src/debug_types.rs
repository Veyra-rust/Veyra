//! Source types and declarations recorded by linked DWARF compilation units.
mod hfa;
mod layout;
mod objc;
mod stack;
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
    #[serde(skip)]
    has_type: bool,
    byte_size: Option<u64>,
    #[serde(flatten)]
    attributes: BTreeMap<&'static str, Value>,
    #[serde(skip)]
    inherited: Vec<usize>,
    #[serde(skip)]
    children: Vec<usize>,
}

/// Insert a name or outer qualifier into an abstract function-pointer declarator.
/// Ordinary scalar and typedef spellings take the token at the end.
pub(crate) fn declarator(ty: &str, token: &str) -> String {
    if let Some((ret, rest)) = ty.split_once("(*")
        && let Some((qualifiers, params)) = rest.split_once(')')
    {
        let space = if qualifiers.ends_with(char::is_alphanumeric) {
            " "
        } else {
            ""
        };
        return format!("{ret}(*{qualifiers}{space}{token}){params}");
    }
    format!("{ty} {token}")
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
    methods: BTreeMap<String, Vec<usize>>,
    externals: BTreeMap<String, Vec<usize>>,
    entry_points: BTreeMap<u64, Vec<usize>>,
}

impl Index {
    pub fn read(image: &Image, address: Option<u64>) -> Result<Self> {
        Self::read_linked(image, address, false)
    }
    pub(crate) fn call_index(image: &Image) -> Result<Self> {
        Self::read_linked(image, None, true)
    }
    fn read_linked(image: &Image, address: Option<u64>, index_entries: bool) -> Result<Self> {
        let dwarf = dwarf::load(image)?;
        let mut units = dwarf.units();
        let mut index = Self::default();
        let mut budget = Budget::default();
        let mut count = 0;
        while let Some(header) = units.next()? {
            crate::bounded(count)?;
            count += 1;
            let unit = dwarf.unit(header)?;
            index.read_unit(unit.unit_ref(&dwarf), address, index_entries, &mut budget)?;
        }
        Ok(index)
    }

    pub fn split(image: &Image, bytes: &[u8], address: Option<u64>) -> Result<Value> {
        let mut rows = Vec::new();
        let mut budget = Budget::default();
        dwarf::visit_split(image, bytes, |id, unit| {
            let mut index = Self::default();
            index.read_unit(unit, address, false, &mut budget)?;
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
        index_entries: bool,
        budget: &mut Budget,
    ) -> Result<()> {
        let mut parents = Vec::new();
        let mut cpp = false;
        let mut entries = unit.entries();
        while let Some(entry) = entries.next_dfs()? {
            crate::bounded(budget.visited)?;
            budget.visited += 1;
            let depth = usize::try_from(entry.depth())?;
            if depth > 2048 || depth > parents.len() {
                return Err("invalid or excessive DWARF nesting".into());
            }
            parents.truncate(depth);
            if depth == 0 {
                cpp = matches!(entry.attr_value(DW_AT_language), Some(AttributeValue::Language(lang))
                    if [DW_LANG_C_plus_plus, DW_LANG_C_plus_plus_03, DW_LANG_C_plus_plus_11,
                        DW_LANG_C_plus_plus_14, DW_LANG_C_plus_plus_17, DW_LANG_C_plus_plus_20,
                        DW_LANG_ObjC_plus_plus].contains(&lang));
            }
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
            let mut record = Self::record(unit, entry, offset, kind, &mut budget.name_bytes)?;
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
            if tag == DW_TAG_subprogram
                && index_entries
                && entry.attr_value(DW_AT_declaration) == Some(AttributeValue::Flag(true))
                && let Some(owner) = parent
                    .and_then(|id| self.records.get(&id))
                    .filter(|r| r.attributes.contains_key("objc_class"))
                    .and_then(|r| r.name.as_ref())
                && let Some(name) = &record.name
                && name.starts_with(&format!("-[{owner} "))
                && name.ends_with(']')
            {
                self.methods.entry(name.clone()).or_default().push(offset);
            }
            if tag == DW_TAG_subprogram && index_entries {
                let pc = match entry
                    .attr_value(DW_AT_entry_pc)
                    .or_else(|| entry.attr_value(DW_AT_low_pc))
                {
                    Some(value) => unit.attr_address(value)?,
                    None => unit.die_ranges(entry)?.next()?.map(|r| r.begin),
                };
                if let Some(pc) = pc {
                    self.entry_points.entry(pc).or_default().push(offset);
                } else if entry.attr_value(DW_AT_declaration) == Some(AttributeValue::Flag(true))
                    && entry.attr_value(DW_AT_external) == Some(AttributeValue::Flag(true))
                {
                    if cpp {
                        record.attributes.insert("prototyped", json!(true));
                    }
                    let linkage = entry
                        .attr_value(DW_AT_linkage_name)
                        .or_else(|| entry.attr_value(DW_AT_MIPS_linkage_name));
                    let key = if let Some(value) = linkage {
                        let s = unit.attr_string(value)?;
                        budget.name_bytes = budget
                            .name_bytes
                            .checked_add(s.bytes().len())
                            .ok_or("DWARF name size overflow")?;
                        if budget.name_bytes > 64 << 20 {
                            return Err("DWARF name budget exceeded".into());
                        }
                        std::str::from_utf8(s.bytes()).ok().map(str::to_owned)
                    } else {
                        record.name.clone()
                    };
                    if let Some(key) = key {
                        self.externals.entry(key).or_default().push(offset);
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
            (DW_AT_byte_stride, "byte_stride"),
            (DW_AT_bit_stride, "bit_stride"),
            (DW_AT_bit_offset, "bit_offset"),
            (DW_AT_count, "count"),
            (DW_AT_alignment, "alignment"),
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
        if matches!(
            e.attr_value(DW_AT_GNU_vector),
            Some(AttributeValue::Flag(true))
        ) {
            attributes.insert("vector", json!(true));
        }
        if let Some(AttributeValue::CallingConvention(cc)) = e.attr_value(DW_AT_calling_convention)
            && cc == DW_CC_pass_by_reference
        {
            attributes.insert("passing_convention", json!("by_reference"));
        }
        if matches!(kind, "subroutine_type" | "subprogram") {
            if let Some(cc) = e.attr_value(DW_AT_calling_convention)
                && cc != AttributeValue::CallingConvention(DW_CC_normal)
            {
                attributes.insert("nonstandard_calling_convention", json!(true));
            }
            if let Some(AttributeValue::Flag(yes)) = e.attr_value(DW_AT_prototyped) {
                attributes.insert("prototyped", json!(yes));
            }
        }
        if e.attr_value(DW_AT_APPLE_runtime_class).is_some() {
            attributes.insert("objc_class", json!(true));
        }
        if e.attr_value(DW_AT_artificial) == Some(AttributeValue::Flag(true)) {
            attributes.insert("artificial", json!(true));
        }
        let ty = e.attr_value(DW_AT_type);
        if let Some(AttributeValue::DebugTypesRef(sig)) = &ty {
            attributes.insert("type_signature", json!(sig.0));
        }
        Ok(Record {
            offset,
            kind,
            name,
            has_type: ty.is_some(),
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

    pub(crate) fn type_name(&self, id: usize, depth: usize) -> Option<String> {
        self.type_spelling(id, depth, &mut 128)
    }

    fn type_spelling(&self, id: usize, depth: usize, budget: &mut usize) -> Option<String> {
        *budget = budget.checked_sub(1)?;
        let r = self.records.get(&id)?;
        if let Some(n) = &r.name {
            return Some(n.clone());
        }
        if depth >= 24 {
            return None;
        }
        if let Some(sub) = self.callback_type(id) {
            let result = match sub.type_offset {
                Some(id) => self.type_spelling(id, depth + 1, budget)?,
                None if !sub.has_type => "void".into(),
                None => return None,
            };
            if result.contains("(*") {
                return None; // Nested anonymous return declarators need a full C type printer.
            }
            let (formals, variadic) = self.formals(&[sub]);
            let mut args = Vec::new();
            for formal in formals {
                let id = self
                    .lineage(formal.offset)
                    .iter()
                    .find_map(|f| f.type_offset)?;
                args.push(self.type_spelling(id, depth + 1, budget)?);
            }
            if variadic {
                args.push("...".into());
            } else if args.is_empty()
                && sub.attributes.get("prototyped") == Some(&Value::Bool(true))
            {
                args.push("void".into());
            }
            return Some(format!("{result} (*)({})", args.join(", ")));
        }
        let base = match r.type_offset {
            Some(id) => self.type_spelling(id, depth + 1, budget)?,
            None if r.kind == "pointer_type" => "void".into(),
            None => return None,
        };
        let operator = match r.kind {
            "pointer_type" => "*",
            "reference_type" => "&",
            "rvalue_reference_type" => "&&",
            "const_type" => "const",
            "volatile_type" => "volatile",
            "restrict_type" => "restrict",
            _ => return None,
        };
        Some(declarator(&base, operator))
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

    /// Mach-O prepends one underscore to the platform-independent linkage name.
    pub(crate) fn external(
        &self,
        symbol: &str,
        abi: &crate::ir::Abi,
    ) -> (
        &[usize],
        std::result::Result<crate::calls::Prototype, crate::calls::ImportPrototype>,
    ) {
        use crate::calls::ImportPrototype::*;
        let Some(ids) = symbol
            .strip_prefix('_')
            .and_then(|name| self.externals.get(name))
        else {
            return (&[], Err(MissingDeclaration));
        };
        let result = (|| {
            let mut signature = None;
            for id in ids {
                let record = &self.records[id];
                if record.attributes.get("prototyped") != Some(&Value::Bool(true))
                    || record
                        .attributes
                        .contains_key("nonstandard_calling_convention")
                {
                    return Err(IncompleteDeclaration);
                }
                let key = (
                    self.callback_types(record).ok_or(IncompleteDeclaration)?,
                    self.formals(&[record]).1,
                );
                if signature.as_ref().is_some_and(|s| *s != key) {
                    return Err(ConflictingDeclarations);
                }
                signature = Some(key);
            }
            let id = ids[0];
            let name = self.records[&id]
                .name
                .clone()
                .ok_or(IncompleteDeclaration)?;
            let mut proto = self
                .prototype(id, None, name, abi)
                .filter(|p| p.complete)
                .ok_or(IncompleteDeclaration)?;
            proto.provenance = "DWARF external declaration".into();
            Ok(proto)
        })();
        (ids, result)
    }

    pub(crate) fn at_entry(
        &self,
        pc: u64,
        abi: &crate::ir::Abi,
    ) -> Option<crate::calls::Prototype> {
        let [id] = self.entry_points.get(&pc)?.as_slice() else {
            return None;
        };
        let name = self.lineage(*id).iter().find_map(|r| r.name.clone())?;
        let mut decl = self.prototype(*id, Some(pc), name, abi)?;
        for a in &decl.parameters {
            let Some((pointer, subroutine)) = a
                .pointer_die
                .and_then(|p| self.callback_type(p).map(|s| (p, s)))
            else {
                continue;
            };
            let Some(position) = a.source_position else {
                continue;
            };
            decl.object_parameters
                .retain(|o| o.source_position != Some(position));
            let name = a.name.clone().unwrap_or_else(|| format!("arg{position}"));
            if let Some(callback) =
                self.lower_callback(pointer, subroutine, position, &a.register, name, abi)
            {
                decl.callback_parameters.push(callback);
            }
        }
        Some(decl)
    }
    pub(crate) fn member_callback(
        &self,
        pointer: usize,
        position: usize,
        register: &str,
        name: String,
        abi: &crate::ir::Abi,
    ) -> Option<crate::calls::CallbackParameter> {
        self.lower_callback(
            pointer,
            self.callback_type(pointer)?,
            position,
            register,
            name,
            abi,
        )
    }
    fn lower_callback(
        &self,
        pointer: usize,
        subroutine: &Record,
        position: usize,
        register: &str,
        name: String,
        abi: &crate::ir::Abi,
    ) -> Option<crate::calls::CallbackParameter> {
        if subroutine
            .attributes
            .contains_key("nonstandard_calling_convention")
        {
            return None;
        }
        let (formals, variadic) = self.formals(&[subroutine]);
        if variadic
            || subroutine.attributes.get("prototyped") == Some(&Value::Bool(false))
            || (formals.is_empty()
                && subroutine.attributes.get("prototyped") != Some(&Value::Bool(true)))
        {
            return None;
        }
        let signature = self.prototype(subroutine.offset, None, name, abi)?;
        (signature.complete
            && signature.register_arguments_only
            && signature.result_lanes.is_empty()
            && signature.result_storage.is_none()
            && !signature
                .object_parameters
                .iter()
                .any(|p| p.kind == crate::ir::object_args::Passing::ByValue)
            && signature.parameters.iter().all(|p| p.offset.is_none()))
        .then(|| crate::calls::CallbackParameter {
            position,
            types: self.callback_types(subroutine),
            entry_register: register.into(),
            pointer_die: pointer,
            subroutine_die: subroutine.offset,
            signature,
        })
    }
    fn callback_types(&self, sub: &Record) -> Option<Vec<crate::calls::CallbackType>> {
        use crate::calls::CallbackType;
        fn key(index: &Index, id: usize, outer: bool, depth: usize) -> Option<CallbackType> {
            let next = depth.checked_sub(1)?;
            let r = index.records.get(&id)?;
            match r.kind {
                "typedef" => key(index, r.type_offset?, outer, next),
                "const_type" | "restrict_type" | "volatile_type" if outer => {
                    key(index, r.type_offset?, outer, next)
                }
                "const_type"
                | "restrict_type"
                | "volatile_type"
                | "pointer_type"
                | "reference_type"
                | "rvalue_reference_type" => {
                    let to = match r.type_offset {
                        Some(id) => key(index, id, false, next)?,
                        None if r.kind == "pointer_type" && !r.has_type => CallbackType::Void,
                        None => return None,
                    };
                    Some(CallbackType::Derived(r.kind, Box::new(to)))
                }
                "base_type" => Some(CallbackType::Scalar(
                    r.name.clone()?,
                    r.attributes.get("encoding")?.as_str()?.into(),
                    r.byte_size?,
                )),
                "enumeration_type" | "structure_type" | "union_type" | "class_type" => {
                    Some(CallbackType::Nominal(id))
                }
                _ => None,
            }
        }
        let mut types = vec![match sub.type_offset {
            Some(id) => key(self, id, true, 32)?,
            None if !sub.has_type => CallbackType::Void,
            None => return None,
        }];
        for formal in self.formals(&[sub]).0 {
            let id = self
                .lineage(formal.offset)
                .iter()
                .find_map(|r| r.type_offset)?;
            types.push(key(self, id, true, 32)?);
        }
        Some(types)
    }
    fn callback_type(&self, pointer: usize) -> Option<&Record> {
        let p = self.records.get(&pointer)?;
        if p.kind != "pointer_type" {
            return None;
        }
        let sub = self.unqualified(p.type_offset?, &mut Default::default())?;
        (sub.kind == "subroutine_type").then_some(sub)
    }
    fn scalar(&self, id: usize) -> Option<crate::calls::Scalar> {
        let name = self.type_name(id, 0)?;
        let mut r = self.records.get(&id)?;
        for _ in 0..32 {
            match r.kind {
                "pointer_type" | "reference_type" | "rvalue_reference_type" => {
                    return Some(crate::calls::Scalar {
                        name,
                        bits: 64,
                        floating_point: false,
                        pointer: true,
                        pointer_die: (r.kind == "pointer_type").then_some(r.offset),
                    });
                }
                "base_type"
                    if matches!(
                        r.attributes.get("encoding")?.as_str()?,
                        "DW_ATE_float"
                            | "DW_ATE_boolean"
                            | "DW_ATE_signed"
                            | "DW_ATE_signed_char"
                            | "DW_ATE_unsigned"
                            | "DW_ATE_unsigned_char"
                    ) =>
                {
                    let bytes = r.byte_size?;
                    let floating_point = r.attributes["encoding"] == "DW_ATE_float";
                    if !matches!(bytes, 1 | 2 | 4 | 8)
                        || (floating_point && !matches!(bytes, 4 | 8))
                    {
                        return None;
                    }
                    return Some(crate::calls::Scalar {
                        name,
                        bits: (8 * bytes) as u16,
                        floating_point,
                        pointer: false,
                        pointer_die: None,
                    });
                }
                "typedef" | "const_type" | "restrict_type" | "volatile_type"
                | "enumeration_type" => r = self.records.get(&r.type_offset?)?,
                _ => return None,
            }
        }
        None
    }
    fn prototype(
        &self,
        id: usize,
        pc: Option<u64>,
        name: String,
        abi: &crate::ir::Abi,
    ) -> Option<crate::calls::Prototype> {
        let chain = self.lineage(id);
        let ret_id = chain.iter().find_map(|r| r.type_offset);
        let result_lanes = ret_id.and_then(|i| self.hfa(i)).unwrap_or_default();
        let scalar_return = ret_id.and_then(|i| self.scalar(i));
        let recorded_void = chain.iter().all(|r| !r.has_type);
        let result_storage = ret_id
            .filter(|_| result_lanes.is_empty())
            .and_then(|id| self.result_storage(id));
        let unmapped_return = result_storage.is_none()
            && !recorded_void
            && scalar_return.is_none()
            && result_lanes.is_empty();
        let return_type = scalar_return.or_else(|| {
            let name = if recorded_void {
                "void".to_owned()
            } else {
                self.type_name(ret_id?, 0)?
            };
            let bits = ret_id
                .and_then(|i| self.declared_size(i))
                .and_then(|n| n.checked_mul(8)?.try_into().ok())
                .unwrap_or(0);
            Some(crate::calls::Scalar {
                name,
                bits,
                pointer: false,
                pointer_die: None,
                floating_point: false,
            })
        });
        let (children, variadic) = self.formals(&chain);

        let mut formals = Vec::new();
        let mut parameters = Vec::new();
        let (mut gpr, mut simd, mut next) = (0usize, 0usize, 0usize);
        let mut object_parameters = Vec::new();
        let mut stack_parameters = Vec::new();
        let mut stack_cursor = Some(0u64);
        let mut complete = true;
        let mut all_registers = true;
        let mut banks_known = true;
        for (position, child) in children.into_iter().enumerate() {
            let chain = self.lineage(child.offset);
            let name = chain.iter().find_map(|r| r.name.clone());
            let id = chain.iter().find_map(|r| r.type_offset);
            let type_name = id.and_then(|i| self.type_name(i, 0));
            let start = next;
            let mut mapping = "register";
            let before_stack = stack_parameters.len();
            // Stage B replaces a large nonhomogeneous composite with one pointer.
            // The source formal retains its declared type and argument position.
            let indirect = id.and_then(|i| self.indirect_layout(i));
            let machine_scalar = id.and_then(|i| self.scalar(i)).or_else(|| {
                indirect.as_ref()?;
                Some(crate::calls::Scalar {
                    name: "address of argument copy".into(),
                    bits: 64,
                    pointer: true,
                    pointer_die: None,
                    floating_point: false,
                })
            });
            let mut pointer_layout = None;
            if let Some(ty) = machine_scalar {
                if let Some(die) = ty.pointer_die {
                    pointer_layout = Some(self.pointer_layout(die));
                }
                let reg = if ty.floating_point {
                    let n = simd;
                    simd += 1;
                    (n < 8).then(|| format!("v{n}"))
                } else {
                    let n = gpr;
                    gpr += 1;
                    abi.args.get(n).map(|r| r.to_string())
                };
                if let Some(register) = reg {
                    parameters.push(crate::calls::Argument {
                        source_position: Some(position),
                        abi_register: crate::calls::view(&register, ty.bits),
                        position: next,
                        register,
                        bits: ty.bits,
                        pointer: ty.pointer,
                        pointer_die: ty.pointer_die,
                        name: name.clone(),
                        type_name: type_name.clone(),
                        field: None,
                        offset: None,
                    });
                } else {
                    mapping = if banks_known { "stack" } else { "unmapped" };
                }
                next += 1;
            } else if let Some(lanes) = id.and_then(|i| self.hfa(i)) {
                if simd + lanes.len() <= 8 {
                    for lane in lanes {
                        let register = format!("v{simd}");
                        parameters.push(crate::calls::Argument {
                            source_position: Some(position),
                            abi_register: crate::calls::view(&register, lane.bits),
                            position: next,
                            register,
                            bits: lane.bits,
                            pointer: false,
                            pointer_die: None,
                            name: name.clone(),
                            type_name: type_name.clone(),
                            field: lane.field,
                            offset: lane.offset,
                        });
                        simd += 1;
                        next += 1;
                    }
                } else {
                    simd = 8;
                    mapping = if banks_known { "stack" } else { "unmapped" };
                    next += 1;
                }
            } else {
                mapping = "unmapped";
                next += 1;
                if let Some(words) = id.and_then(|i| self.composite_gprs(i)) {
                    if gpr + words > 8 {
                        mapping = "stack";
                    }
                    gpr = (gpr + words).min(8);
                } else {
                    stack_cursor = None;
                    banks_known = false;
                    simd = 8;
                    gpr = 8;
                }
            }
            if mapping == "stack" && indirect.is_some() {
                if let Some(off) = crate::ir::stack_args::allocate(&mut stack_cursor, 8, 8) {
                    stack_parameters.push(crate::ir::stack_args::Parameter::declared(
                        start,
                        position,
                        off,
                        64,
                        false,
                        name.clone(),
                        None,
                    ));
                }
            } else if mapping == "stack" {
                if let Some(slots) = id
                    .and_then(|id| self.stack_formal(id, &mut stack_cursor, start, position, &name))
                {
                    next = start + slots.len();
                    stack_parameters.extend(slots);
                } else {
                    stack_cursor = None;
                }
            }
            all_registers &= mapping == "register";
            let mapped = mapping == "register" || stack_parameters.len() > before_stack;
            if mapped && (indirect.is_some() || pointer_layout.is_some()) {
                let carrier = if mapping == "register" {
                    parameters
                        .last()
                        .map(|a| crate::ir::object_args::Carrier::Register(a.register.clone()))
                } else {
                    stack_parameters
                        .get(before_stack)
                        .map(|s| crate::ir::object_args::Carrier::Stack(s.offset))
                };
                if let Some(carrier) = carrier {
                    let (kind, size, fields) = if let Some((size, fields)) = indirect {
                        (crate::ir::object_args::Passing::ByValue, Some(size), fields)
                    } else {
                        let layout = pointer_layout.unwrap_or_default();
                        (
                            crate::ir::object_args::Passing::ExplicitPointer,
                            layout.stride,
                            layout.members,
                        )
                    };
                    object_parameters.push(crate::ir::object_args::Parameter {
                        carrier,
                        kind,
                        source_position: Some(position),
                        name: name.clone(),
                        type_name: type_name.clone(),
                        byte_size: size,
                        fields,
                        accesses_truncated: false,
                        accesses: vec![],
                    });
                }
            }
            complete &= mapped;
            formals.push(crate::calls::Formal {
                name,
                type_name,
                position,
                first_operand: start,
                mapping: mapping.into(),
                operand_count: if mapped { next - start } else { 0 },
            });
        }
        Some(crate::calls::Prototype {
            callback_parameters: Vec::new(),
            variadic,
            unnamed_stack_start: if variadic {
                stack_cursor.and_then(|off| Some(off.checked_add(7)? & !7))
            } else {
                None
            },
            object_parameters,
            stack_parameters,
            result_storage,
            formals,
            result_lanes,
            unmapped_return,
            inferred_fp_result_bits: None,
            source_order_unknown: false,
            name,
            target: pc,
            provenance: if pc.is_some() {
                "DWARF subprogram entry"
            } else {
                "DWARF subroutine type"
            }
            .into(),
            complete: complete && !unmapped_return,
            register_arguments_only: all_registers && !variadic,
            observed_caller_stack: false,
            parameters,
            return_type,
        })
    }

    fn declared_value(&self, chain: &[&Record]) -> Value {
        let ty = chain.iter().find_map(|r| r.type_offset);
        json!({"name":chain.iter().find_map(|r| r.name.as_ref()),"type_offset":ty,
            "type_name":ty.and_then(|id| self.type_name(id,0))})
    }

    fn formals<'a>(&'a self, chain: &[&Record]) -> (Vec<&'a Record>, bool) {
        // Optimized concrete DIEs can omit unused formals. Retain their slots
        // from the abstract origin or specification when it is more complete.
        let mut formals = vec![];
        let mut variadic = false;
        for r in chain {
            let mut candidates = vec![];
            for child in r.children.iter().filter_map(|id| self.records.get(id)) {
                match child.kind {
                    "formal_parameter" => candidates.push(child),
                    "unspecified_parameters" => variadic = true,
                    _ => {}
                }
            }
            if candidates.len() > formals.len() {
                formals = candidates;
            }
        }
        (formals, variadic)
    }

    fn signatures(&self) -> Vec<Value> {
        self.selected
            .iter()
            .map(|&id| {
                let chain = self.lineage(id);
                let mut item = self.declared_value(&chain);
                let (formals, variadic) = self.formals(&chain);
                let params = formals
                    .into_iter()
                    .map(|r| self.declared_value(&self.lineage(r.offset)))
                    .collect::<Vec<_>>();
                item["parameters"] = json!(params);
                item["variadic"] = json!(variadic);
                item["offset"] = json!(id);
                item["provenance"] = json!("DWARF subprogram address range");
                item
            })
            .collect()
    }
}
