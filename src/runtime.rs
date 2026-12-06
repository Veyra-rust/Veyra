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

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct MethodEncoding {
    pub owner: Option<String>,
    pub class_method: bool,
    pub entry: u64,
    pub encoding: Option<String>,
}

#[derive(Default)]
pub(crate) struct Methods {
    pub selectors: BTreeMap<u64, String>,
    pub methods: BTreeMap<String, Vec<MethodEncoding>>,
    parents: BTreeMap<String, String>,
}

impl Methods {
    pub(crate) fn read(image: &Image) -> Result<Self> {
        let mut catalog = Self::default();
        let Ok(rt) = Runtime::new(image) else {
            crate::analysis::checkpoint()?;
            return Ok(catalog);
        };
        let mut visited = std::collections::BTreeSet::new();
        let mut entries = 0;
        for s in &image.sections {
            if !matches!(
                s.name.as_str(),
                "__objc_selrefs" | "__objc_classlist" | "__objc_catlist"
            ) {
                continue;
            }
            for i in 0..image.bytes(s).len() / 8 {
                crate::bounded(entries)?;
                entries += 1;
                let Some(slot) = s.address.checked_add((i * 8) as u64) else {
                    break;
                };
                let Some(ptr) = rt.pointer(slot).filter(|&a| a != 0) else {
                    continue;
                };
                if s.name == "__objc_selrefs" {
                    if let Some(name) = rt.string(ptr) {
                        catalog.selectors.insert(slot, name.into());
                    }
                    continue;
                }
                if !visited.insert((s.index, ptr)) {
                    continue;
                }
                if s.name == "__objc_catlist" {
                    let owner = rt
                        .ptr_at(ptr, 8)
                        .and_then(|c| rt.class_info(c))
                        .map(|(_, n)| n);
                    for (off, class_method) in [(16, false), (24, true)] {
                        if let Some(list) = rt.ptr_at(ptr, off) {
                            catalog.list(&rt, list, owner, class_method, &mut entries)?;
                        }
                    }
                } else if let Some((ro, name)) = rt.class_info(ptr) {
                    if let Some((_, parent)) = rt.ptr_at(ptr, 8).and_then(|p| rt.class_info(p)) {
                        catalog.parents.insert(name.into(), parent.into());
                    }
                    if let Some(list) = rt.ptr_at(ro, 32) {
                        catalog.list(&rt, list, Some(name), false, &mut entries)?;
                    }
                    if let Some(list) = rt
                        .pointer(ptr)
                        .and_then(|p| rt.class_info(p))
                        .and_then(|(r, _)| rt.ptr_at(r, 32))
                    {
                        catalog.list(&rt, list, Some(name), true, &mut entries)?;
                    }
                }
            }
        }
        Ok(catalog)
    }

    pub fn related(&self, a: &str, b: &str) -> bool {
        let descends = |child: &str, ancestor: &str| {
            if child == ancestor {
                return true;
            }
            let mut next = self.parents.get(child);
            for _ in 0..128 {
                let Some(parent) = next else { break };
                if parent == ancestor {
                    return true;
                }
                next = self.parents.get(parent);
            }
            false
        };
        descends(a, b) || descends(b, a)
    }

    fn list(
        &mut self,
        rt: &Runtime<'_>,
        list: u64,
        owner: Option<&str>,
        class_method: bool,
        entries: &mut usize,
    ) -> Result<()> {
        if list == 0 || !list.is_multiple_of(4) {
            return Ok(());
        }
        let Some((flags, count)) = rt
            .word(list)
            .zip(list.checked_add(4).and_then(|a| rt.word(a)))
        else {
            return Ok(());
        };
        let relative = flags & 0x80000000 != 0;
        let stride = (flags & 0xfffc) as usize;
        if stride != (if relative { 12 } else { 24 }) || flags & 0x7fff0000 != 0 {
            return Ok(());
        }
        let Some(data) = rt.bytes(list).and_then(|b| b.get(8..)) else {
            return Ok(());
        };
        for i in 0..(count as usize).min(data.len() / stride) {
            crate::bounded(*entries)?;
            *entries += 1;
            let Some(entry) = list.checked_add((8 + i * stride) as u64) else {
                break;
            };
            let (name, encoding) = if relative {
                (
                    rt.relative(entry).and_then(|s| rt.pointer(s)),
                    entry.checked_add(4).and_then(|a| rt.relative(a)),
                )
            } else {
                (rt.pointer(entry), rt.ptr_at(entry, 8))
            };
            if let Some(name) = name.and_then(|a| rt.string(a)) {
                self.methods
                    .entry(name.into())
                    .or_default()
                    .push(MethodEncoding {
                        owner: owner.map(str::to_owned),
                        class_method,
                        entry,
                        encoding: encoding.and_then(|a| rt.string(a)).map(str::to_owned),
                    });
            }
        }
        Ok(())
    }
}
impl Runtime<'_> {
    fn ptr_at(&self, base: u64, off: u64) -> Option<u64> {
        self.pointer(base.checked_add(off)?).filter(|&p| p != 0)
    }
    fn class_info(&self, class: u64) -> Option<(u64, &str)> {
        let ro = self.ptr_at(class, 32)? & !7;
        Some((ro, self.string(self.ptr_at(ro, 24)?)?))
    }
    fn relative(&self, field: u64) -> Option<u64> {
        field.checked_add_signed(i64::from(self.word(field)? as i32))
    }
}
