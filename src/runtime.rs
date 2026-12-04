//! Linked Swift nominal descriptor and Objective-C class_ro_t name resolution.
use crate::{Result, image::Image};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub(crate) struct Runtime<'a> {
    image: &'a Image,
    fixups: BTreeMap<u64, Option<u64>>,
}
impl<'a> Runtime<'a> {
    pub fn new(image: &'a Image) -> Result<Self> {
        let mut fixups = BTreeMap::new();
        if image.header.format == "MachO" && image.header.kind != "Relocatable" {
            let f = image.object()?;
            use object::{Object, ObjectSegment};
            let base = f
                .segments()
                .find(|s| s.name().ok().flatten() == Some("__TEXT"))
                .map(|s| s.address());
            let fixes = crate::metadata::inspect(image, "fixups")?;
            for row in fixes.as_array().into_iter().flatten() {
                if let Some(a) = row["address"].as_u64() {
                    fixups.insert(
                        a,
                        row["detail"]["target_offset"]
                            .as_u64()
                            .filter(|_| row["kind"] == "rebase")
                            .and_then(|v| base?.checked_add(v)),
                    );
                }
            }
        }
        Ok(Self { image, fixups })
    }
    fn bytes(&self, a: u64) -> Option<&[u8]> {
        self.image.sections.iter().find_map(|s| {
            if s.kind.contains("Debug") || s.kind == "Metadata" {
                return None;
            }
            let off = a.checked_sub(s.address)?;
            if off >= s.size.min(s.file_size) {
                return None;
            }
            self.image.bytes(s).get(off as usize..)
        })
    }
    fn word(&self, a: u64) -> Option<u32> {
        let b = self.bytes(a)?.get(..4)?.try_into().ok()?;
        Some(if self.image.header.big_endian {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        })
    }
    fn pointer(&self, a: u64) -> Option<u64> {
        if let Some(v) = self.fixups.get(&a) {
            return *v;
        }
        let b = self.bytes(a)?.get(..8)?.try_into().ok()?;
        Some(if self.image.header.big_endian {
            u64::from_be_bytes(b)
        } else {
            u64::from_le_bytes(b)
        })
    }
    fn string(&self, a: u64) -> Option<&str> {
        let b = self.bytes(a)?;
        let end = b.iter().take(4096).position(|&x| x == 0)?;
        std::str::from_utf8(&b[..end])
            .ok()
            .filter(|s| !s.is_empty())
    }
    pub fn objc(&self, slot: u64, kind: &str) -> Option<Value> {
        if self.image.header.kind == "Relocatable" || self.image.header.bits != 64 {
            return None;
        }
        let a = self.pointer(slot)?;
        let name = match kind {
            "__objc_selrefs" => self.string(a)?,
            "__objc_classlist" => {
                let data = self.pointer(a.checked_add(32)?)? & !7;
                self.string(self.pointer(data.checked_add(24)?)?)?
            }
            "__objc_catlist" => self.string(self.pointer(a)?)?,
            "__objc_protolist" => self.string(self.pointer(a.checked_add(8)?)?)?,
            _ => return None,
        };
        Some(json!({"address":a,"name":name}))
    }
    pub fn swift(&self, a: u64) -> Option<Value> {
        if self.image.header.kind == "Relocatable" || !a.is_multiple_of(4) {
            return None;
        }
        let flags = self.word(a)?;
        let kind = match flags & 31 {
            16 => "class",
            17 => "struct",
            18 => "enum",
            3 => "protocol",
            _ => return None,
        };
        let field = a.checked_add(8)?;
        let name = self.string(field.checked_add_signed(self.word(field)? as i32 as i64)?)?;
        Some(json!({"address":a,"context_kind":kind,"name":name,"flags":flags}))
    }
}
