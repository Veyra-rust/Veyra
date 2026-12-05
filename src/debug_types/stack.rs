//! Darwin named stack arguments, using the same scalar and HFA classification
//! as register arguments. Stop assigning offsets after a layout we cannot size.
use super::Index;
use crate::ir::stack_args::{Parameter, allocate};

struct Part {
    offset: Option<u64>,
    field: Option<String>,
    bits: u16,
    floating: bool,
}

impl Index {
    pub(super) fn stack_formal(
        &self,
        id: usize,
        cursor: &mut Option<u64>,
        first: usize,
        source: usize,
        name: &Option<String>,
    ) -> Option<Vec<Parameter>> {
        let ty = self.unqualified(id, &mut Default::default())?;
        let size = self.storage_size(ty, 16)?;
        let parts = if let Some(s) = self.scalar(id) {
            vec![Part {
                offset: None,
                field: None,
                bits: s.bits,
                floating: s.floating_point,
            }]
        } else if let Some(lanes) = self.hfa(id) {
            lanes
                .into_iter()
                .map(|l| Part {
                    offset: l.offset,
                    field: l.field,
                    bits: l.bits,
                    floating: true,
                })
                .collect()
        } else {
            // Larger non-HFAs are passed by address. Inline members apply
            // only to a small trivial composite that exhausted the GPR bank.
            if size > 16 || self.composite_gprs(id).is_none() {
                return None;
            }
            let mut parts = Vec::new();
            let mut end = 0;
            for die in &ty.children {
                let m = self.records.get(die)?;
                if m.kind != "member" {
                    continue;
                }
                let field = self.scalar(m.type_offset?)?;
                let bytes = u64::from(field.bits).div_ceil(8);
                let off = m.attributes.get("member_offset")?.as_u64()?;
                if off < end
                    || !off.is_multiple_of(bytes)
                    || m.attributes.contains_key("data_bit_offset")
                {
                    return None;
                }
                end = off.checked_add(bytes)?;
                if end > size {
                    return None;
                }
                let label = m.name.clone().filter(|v| {
                    !v.is_empty()
                        && !v.as_bytes()[0].is_ascii_digit()
                        && v.bytes().all(|ch| ch.is_ascii_alphanumeric() || ch == b'_')
                });
                parts.push(Part {
                    offset: Some(off),
                    field: label,
                    bits: field.bits,
                    floating: field.floating_point,
                });
            }
            parts
        };
        let natural = parts.iter().map(|p| u64::from(p.bits).div_ceil(8)).max()?;
        let align = ty
            .attributes
            .get("alignment")
            .map_or(Some(natural), |v| v.as_u64())?;
        let base = allocate(cursor, size, align)?;
        Some(
            parts
                .into_iter()
                .enumerate()
                .map(|(i, p)| {
                    Parameter::declared(
                        first + i,
                        source,
                        base + p.offset.unwrap_or(0),
                        p.bits,
                        p.floating,
                        name.clone(),
                        p.offset.map(|off| (p.field, off)),
                    )
                })
                .collect(),
        )
    }
}
