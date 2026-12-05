use super::{Index, Record};
use crate::calls::{Member, PointerLayout, Qualifiers};

impl Index {
    pub(super) fn unqualified(&self, mut id: usize, quals: &mut Qualifiers) -> Option<&Record> {
        for _ in 0..32 {
            let r = self.records.get(&id)?;
            match r.kind {
                "const_type" => quals.is_const = true,
                "volatile_type" => quals.is_volatile = true,
                "typedef" | "restrict_type" => {}
                _ => return Some(r),
            }
            id = r.type_offset?;
        }
        None
    }

    pub(super) fn storage_size(&self, t: &Record, depth: u8) -> Option<u64> {
        if let Some(bytes) = t.byte_size {
            return Some(bytes);
        }
        if t.kind == "pointer_type" {
            return Some(8);
        }
        if depth == 0
            || t.kind != "array_type"
            || t.attributes.contains_key("bit_stride")
            || t.attributes.contains_key("byte_stride")
        {
            return None;
        }
        let elem = self.unqualified(t.type_offset?, &mut Qualifiers::default())?;
        let mut size = self.storage_size(elem, depth - 1)?;
        let mut dimensions = 0;
        for dim in t
            .children
            .iter()
            .filter_map(|id| self.records.get(id))
            .filter(|r| r.kind == "subrange_type")
        {
            let a = &dim.attributes;
            if a.contains_key("byte_stride") || a.contains_key("bit_stride") {
                return None;
            }
            let count = if let Some(n) = a.get("count") {
                n.as_u64()?
            } else {
                let lo = a.get("lower_bound").map_or(Some(0), |l| l.as_u64())?;
                a.get("upper_bound")?
                    .as_u64()?
                    .checked_sub(lo)?
                    .checked_add(1)?
            };
            size = size.checked_mul(count)?;
            dimensions += 1;
        }
        (dimensions != 0).then_some(size)
    }
    fn layout_members(&self, agg: &Record, stride: u64) -> Option<Vec<Member>> {
        let mut members = Vec::new();
        for id in &agg.children {
            let member = self.records.get(id)?;
            if member.kind == "inheritance" {
                return None;
            }
            if member.kind != "member" {
                continue;
            }
            let attrs = &member.attributes;
            // Dynamic locations, bit fields and unknown sizes cannot rule out
            // an overlapping access to a different member.
            if ["bit_size", "bit_offset", "data_bit_offset"]
                .iter()
                .any(|k| attrs.contains_key(k))
            {
                return None;
            }
            let offset = match attrs.get("member_offset") {
                Some(v) => v.as_u64()?,
                None if agg.kind == "union_type" => 0,
                None => return None,
            };
            let mut qualifiers = Qualifiers::default();
            let t = self.unqualified(member.type_offset?, &mut qualifiers)?;
            let size = self.storage_size(t, 16)?;
            if size == 0 || offset.checked_add(size)? > stride {
                return None;
            }
            let encoding = t.attributes.get("encoding").and_then(|v| v.as_str());
            let signed = matches!(encoding, Some("DW_ATE_signed" | "DW_ATE_signed_char"));
            let integer = t.kind == "base_type"
                && (signed || matches!(encoding, Some("DW_ATE_unsigned" | "DW_ATE_unsigned_char")));
            let pointer_type = if t.kind == "pointer_type" && size == 8 {
                self.type_name(member.type_offset?, 0)
            } else {
                None
            };
            let name = member
                .name
                .as_ref()
                .filter(|s| {
                    (integer || pointer_type.is_some())
                        && !s.is_empty()
                        && !s.as_bytes()[0].is_ascii_digit()
                        && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                })
                .cloned();
            members.push(Member {
                callback: self
                    .callback_type(t.offset)
                    .map(|_| crate::calls::CallbackField {
                        member_die: member.offset,
                        pointer_die: t.offset,
                    }),
                offset,
                size,
                name,
                pointer_type,
                signed,
                qualifiers,
            });
        }
        Some(members)
    }

    // A non-vector integer or pointer subobject excludes both the HFA and HVA
    // register exceptions. Follow nested C arrays and members with a DIE budget.
    fn has_integral_subobject(&self, id: usize, budget: &mut usize, depth: u8) -> bool {
        let Some(r) = self.unqualified(id, &mut Qualifiers::default()) else {
            return false;
        };
        if depth == 0
            || *budget == 0
            || r.attributes.contains_key("vector")
            || r.attributes.contains_key("passing_convention")
        {
            return false;
        }
        *budget -= 1;
        match r.kind {
            "base_type" | "pointer_type" => self.scalar(id).is_some_and(|t| !t.floating_point),
            "array_type" => {
                self.storage_size(r, depth).is_some_and(|n| n > 0)
                    && r.type_offset
                        .is_some_and(|elem| self.has_integral_subobject(elem, budget, depth - 1))
            }
            "structure_type" | "union_type" => r
                .children
                .iter()
                .filter_map(|c| self.records.get(c))
                .any(|m| {
                    m.kind == "member"
                        && !m.attributes.contains_key("bit_size")
                        && (r.kind == "union_type"
                            || m.attributes
                                .get("member_offset")
                                .is_some_and(|o| o.is_u64()))
                        && m.type_offset
                            .is_some_and(|t| self.has_integral_subobject(t, budget, depth - 1))
                }),
            _ => false,
        }
    }

    pub(super) fn indirect_layout(&self, id: usize) -> Option<(u64, Vec<Member>)> {
        let t = self.unqualified(id, &mut Qualifiers::default())?;
        let size = t.byte_size?;
        if size <= 16
            || !matches!(t.kind, "structure_type" | "union_type")
            || t.attributes.contains_key("passing_convention")
        {
            return None;
        }
        // Four 128-bit members are the largest short-vector aggregate eligible
        // for register return. Size alone cannot classify smaller aggregates.
        if size <= 64
            && self.composite_gprs(id).is_none()
            && !self.has_integral_subobject(id, &mut 256, 16)
        {
            return None;
        }
        Some((size, self.layout_members(t, size).unwrap_or_default()))
    }
    pub(super) fn result_storage(&self, id: usize) -> Option<crate::ir::result_storage::Storage> {
        let (size, members) = self.indirect_layout(id)?;
        let fields = members
            .into_iter()
            .map(|m| crate::ir::result_storage::Field {
                offset: m.offset,
                size: m.size,
                name: m.name,
            })
            .collect();
        Some(crate::ir::result_storage::Storage::new(Some(size), fields))
    }

    pub(crate) fn pointer_layout(&self, id: usize) -> PointerLayout {
        let mut layout = PointerLayout::default();
        let Some(t) = self
            .records
            .get(&id)
            .and_then(|p| p.type_offset)
            .and_then(|id| self.unqualified(id, &mut layout.qualifiers))
        else {
            return layout;
        };
        if matches!(t.kind, "structure_type" | "class_type" | "union_type")
            && let Some(stride) = t.byte_size.filter(|s| *s > 0)
        {
            if let Some(fields) = self.layout_members(t, stride) {
                layout.stride = Some(stride);
                layout.members = fields;
            } else {
                // When positions are unknown, any member's qualifiers may
                // apply to a byte access into this aggregate.
                for m in t
                    .children
                    .iter()
                    .filter_map(|id| self.records.get(id))
                    .filter(|m| m.kind == "member")
                {
                    if let Some(id) = m.type_offset {
                        self.unqualified(id, &mut layout.qualifiers);
                    }
                }
            }
        }
        layout
    }
}
