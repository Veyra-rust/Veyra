use super::Index;
use crate::{
    calls::Prototype,
    ir::{Abi, objc::Integer},
};

impl Index {
    pub(crate) fn objc_class(&self, pointer: usize) -> Option<String> {
        let ptr = self.records.get(&pointer)?;
        let class = self.unqualified(ptr.type_offset?, &mut Default::default())?;
        class
            .attributes
            .contains_key("objc_class")
            .then(|| class.name.clone())?
    }
    pub(crate) fn objc_declarations(&self, class: &str, selector: &str) -> &[usize] {
        self.methods
            .get(&format!("-[{class} {selector}]"))
            .map_or(&[], Vec::as_slice)
    }
    pub(crate) fn objc_signature(
        &self,
        id: usize,
        selector: &str,
        abi: &Abi,
    ) -> Option<(Vec<Integer>, Prototype)> {
        let record = &self.records[&id];
        let (args, variadic) = self.formals(&[record]);
        if variadic
            || args.len() < 2
            || !args[..2]
                .iter()
                .all(|r| r.attributes.contains_key("artificial"))
            || record
                .attributes
                .contains_key("nonstandard_calling_convention")
        {
            return None;
        }
        let mut types = Vec::new();
        for r in std::iter::once(record).chain(args.into_iter().skip(2)) {
            let ty = self.unqualified(r.type_offset?, &mut Default::default())?;
            let ty = if ty.kind == "enumeration_type" {
                self.unqualified(ty.type_offset?, &mut Default::default())?
            } else {
                ty
            };
            let kind = match ty.attributes.get("encoding")?.as_str()? {
                "DW_ATE_signed" | "DW_ATE_signed_char" => 's',
                "DW_ATE_unsigned" | "DW_ATE_unsigned_char" => 'u',
                "DW_ATE_boolean" => 'b',
                _ => return None,
            };
            let bits = match ty.byte_size? {
                1 => 8,
                2 => 16,
                4 => 32,
                8 => 64,
                _ => return None,
            };
            types.push(Integer::new(bits, kind));
        }
        let mut proto = self.prototype(id, None, selector.into(), abi)?;
        if !proto.complete
            || !proto
                .parameters
                .get(..2)?
                .iter()
                .all(|p| p.bits == 64 && p.pointer)
        {
            return None;
        }
        proto.provenance = "DWARF Objective-C instance method declaration".into();
        Some((types, proto))
    }
}
