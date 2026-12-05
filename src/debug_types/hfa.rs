//! Classify ordinary ARM64 Mach-O homogeneous FP aggregates from object layout.
use super::{Index, Record};
use crate::calls::{Lane, Qualifiers};

struct Field {
    bits: u16,
    offset: u64,
    path: Option<String>,
}

impl Index {
    pub(super) fn declared_size(&self, id: usize) -> Option<u64> {
        self.storage_size(self.unqualified(id, &mut Qualifiers::default())?, 16)
    }

    pub(super) fn hfa(&self, id: usize) -> Option<Vec<Lane>> {
        let root = self.unqualified(id, &mut Qualifiers::default())?;
        if !matches!(root.kind, "structure_type" | "union_type" | "class_type") {
            return None;
        }
        let fields = self.hfa_fields(root, 16, &mut 256)?;
        Some(
            fields
                .into_iter()
                .enumerate()
                .map(|(i, f)| Lane::new(i, f.bits, f.path, Some(f.offset)))
                .collect(),
        )
    }

    fn hfa_fields(&self, r: &Record, depth: u8, budget: &mut u16) -> Option<Vec<Field>> {
        if depth == 0
            || r.attributes.contains_key("passing_convention")
            || r.attributes.contains_key("vector")
        {
            return None;
        }
        *budget = budget.checked_sub(1)?;
        if r.kind == "base_type" && r.attributes.get("encoding")? == "DW_ATE_float" {
            let bytes = r.byte_size?;
            return matches!(bytes, 4 | 8).then(|| {
                vec![Field {
                    bits: (bytes * 8) as u16,
                    offset: 0,
                    path: Some(String::new()),
                }]
            });
        }
        let mut fields = Vec::<Field>::new();
        let size = self.storage_size(r, depth)?;
        match r.kind {
            "structure_type" | "union_type" | "class_type" => {
                let union = r.kind == "union_type";
                for id in &r.children {
                    let m = self.records.get(id)?;
                    if m.kind == "inheritance" {
                        return None;
                    }
                    if m.kind != "member" {
                        continue;
                    }
                    if ["bit_size", "bit_offset", "data_bit_offset"]
                        .iter()
                        .any(|k| m.attributes.contains_key(k))
                    {
                        return None;
                    }
                    let offset = match m.attributes.get("member_offset") {
                        Some(v) => v.as_u64()?,
                        None if union => 0,
                        None => return None,
                    };
                    let t = self.unqualified(m.type_offset?, &mut Qualifiers::default())?;
                    if offset.checked_add(self.storage_size(t, depth - 1)?)? > size
                        || (union && offset != 0)
                    {
                        return None;
                    }
                    let name = m.name.as_ref().filter(|s| {
                        !s.is_empty()
                            && !s.as_bytes()[0].is_ascii_digit()
                            && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                    });
                    for mut f in self.hfa_fields(t, depth - 1, budget)? {
                        f.offset = f.offset.checked_add(offset)?;
                        f.path = name.zip(f.path).map(|(prefix, tail)| {
                            if tail.is_empty() || tail.starts_with('[') {
                                format!("{prefix}{tail}")
                            } else {
                                format!("{prefix}.{tail}")
                            }
                        });
                        if union && let Some(old) = fields.iter_mut().find(|p| p.offset == f.offset)
                        {
                            if old.bits != f.bits {
                                return None;
                            }
                            old.path = None; // Same storage, multiple valid designators.
                        } else {
                            if fields.len() == 4 {
                                return None;
                            }
                            fields.push(f);
                        }
                    }
                }
            }
            "array_type" => {
                if r.attributes.contains_key("bit_stride")
                    || r.attributes.contains_key("byte_stride")
                {
                    return None;
                }
                let elem = self.unqualified(r.type_offset?, &mut Qualifiers::default())?;
                let stride = self.storage_size(elem, depth - 1)?;
                let mut paths = vec![String::new()];
                for dim in r
                    .children
                    .iter()
                    .filter_map(|id| self.records.get(id))
                    .filter(|d| d.kind == "subrange_type")
                {
                    *budget = budget.checked_sub(1)?;
                    let a = &dim.attributes;
                    if a.contains_key("bit_stride")
                        || a.contains_key("byte_stride")
                        || a.get("lower_bound").is_some_and(|v| v.as_u64() != Some(0))
                    {
                        return None;
                    }
                    let count = match a.get("count") {
                        Some(c) => c.as_u64()?,
                        None => a.get("upper_bound")?.as_u64()?.checked_add(1)?,
                    };
                    if count == 0 || count > 4 / paths.len() as u64 {
                        return None;
                    }
                    paths = paths
                        .iter()
                        .flat_map(|p| (0..count).map(move |i| format!("{p}[{i}]")))
                        .collect();
                }
                if paths[0].is_empty() || size != stride.checked_mul(paths.len() as u64)? {
                    return None;
                }
                for (i, p) in paths.iter().enumerate() {
                    for mut f in self.hfa_fields(elem, depth - 1, budget)? {
                        if fields.len() == 4 {
                            return None;
                        }
                        f.offset = f.offset.checked_add(stride.checked_mul(i as u64)?)?;
                        f.path = f.path.map(|suffix| {
                            if suffix.is_empty() || suffix.starts_with('[') {
                                format!("{p}{suffix}")
                            } else {
                                format!("{p}.{suffix}")
                            }
                        });
                        fields.push(f);
                    }
                }
            }
            _ => return None,
        }
        fields.sort_by_key(|f| f.offset);
        let bits = fields.first()?.bits;
        let bytes = u64::from(bits / 8);
        if size != bytes * fields.len() as u64
            || fields
                .iter()
                .enumerate()
                .any(|(i, f)| f.bits != bits || f.offset != i as u64 * bytes)
        {
            return None;
        }
        Some(fields)
    }

    // For ordinary C structs of known scalars we can advance the GPR bank
    // even when the register-to-field mapping itself is unsupported.
    pub(super) fn composite_gprs(&self, id: usize) -> Option<usize> {
        let r = self.unqualified(id, &mut Qualifiers::default())?;
        if r.kind != "structure_type" || r.attributes.contains_key("passing_convention") {
            return None;
        }
        let mut count = 0;
        let mut integer = false;
        let mut widths = std::collections::BTreeSet::new();
        for id in &r.children {
            let m = self.records.get(id)?;
            if m.kind == "inheritance" {
                return None;
            }
            if m.kind != "member" {
                continue;
            }
            if !m.attributes.get("member_offset")?.is_u64() || m.attributes.contains_key("bit_size")
            {
                return None;
            }
            let t = self.scalar(m.type_offset?)?;
            count += 1;
            integer |= !t.floating_point;
            widths.insert(t.bits);
        }
        if !integer && count <= 4 && widths.len() == 1 {
            return None;
        }
        let size = r.byte_size?.max(1);
        Some(if size > 16 {
            1
        } else {
            size.div_ceil(8) as usize
        })
    }
}
