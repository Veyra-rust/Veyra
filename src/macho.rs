//! Mach-O load-command evidence. Keep independent tables independently readable.
pub mod objc;
pub mod stubs;
use crate::{
    Result, bounded,
    image::{Header, Slice},
};
use object::{
    Endian, Object, ObjectSegment,
    macho::*,
    read::macho::{LoadCommandData, MachHeader, MachOFile},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

macro_rules! commands {
    ($($id:ident),* $(,)?) => {
        fn name(cmd: LoadCommandType) -> Option<&'static str> {
            match cmd { $($id => Some(stringify!($id)),)* _ => None }
        }
    }
}
commands!(
    LC_SEGMENT,
    LC_SYMTAB,
    LC_SYMSEG,
    LC_THREAD,
    LC_UNIXTHREAD,
    LC_LOADFVMLIB,
    LC_IDFVMLIB,
    LC_IDENT,
    LC_FVMFILE,
    LC_PREPAGE,
    LC_DYSYMTAB,
    LC_LOAD_DYLIB,
    LC_ID_DYLIB,
    LC_LOAD_DYLINKER,
    LC_ID_DYLINKER,
    LC_PREBOUND_DYLIB,
    LC_ROUTINES,
    LC_SUB_FRAMEWORK,
    LC_SUB_UMBRELLA,
    LC_SUB_CLIENT,
    LC_SUB_LIBRARY,
    LC_TWOLEVEL_HINTS,
    LC_PREBIND_CKSUM,
    LC_LOAD_WEAK_DYLIB,
    LC_SEGMENT_64,
    LC_ROUTINES_64,
    LC_UUID,
    LC_RPATH,
    LC_CODE_SIGNATURE,
    LC_SEGMENT_SPLIT_INFO,
    LC_REEXPORT_DYLIB,
    LC_LAZY_LOAD_DYLIB,
    LC_ENCRYPTION_INFO,
    LC_DYLD_INFO,
    LC_DYLD_INFO_ONLY,
    LC_LOAD_UPWARD_DYLIB,
    LC_VERSION_MIN_MACOSX,
    LC_VERSION_MIN_IPHONEOS,
    LC_FUNCTION_STARTS,
    LC_DYLD_ENVIRONMENT,
    LC_MAIN,
    LC_DATA_IN_CODE,
    LC_SOURCE_VERSION,
    LC_DYLIB_CODE_SIGN_DRS,
    LC_ENCRYPTION_INFO_64,
    LC_LINKER_OPTION,
    LC_LINKER_OPTIMIZATION_HINT,
    LC_VERSION_MIN_TVOS,
    LC_VERSION_MIN_WATCHOS,
    LC_NOTE,
    LC_BUILD_VERSION,
    LC_DYLD_EXPORTS_TRIE,
    LC_DYLD_CHAINED_FIXUPS,
    LC_FILESET_ENTRY,
    LC_ATOM_INFO,
    LC_FUNCTION_VARIANTS,
    LC_FUNCTION_VARIANT_FIXUPS,
    LC_TARGET_TRIPLE,
);

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExportStatus {
    Absent,
    Empty,
    Present,
    Malformed,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NameSource {
    LcSymtab,
    LcDyldExportsTrie,
    LcDyldInfo,
    LcDyldInfoOnly,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExportData {
    pub status: ExportStatus,
    pub command: Option<NameSource>,
    pub command_file_offset: Option<u64>,
    pub dataoff: Option<u32>,
    pub datasize: Option<u32>,
    pub diagnostic: Option<String>,
}
impl ExportData {
    pub fn source(&self) -> NameSource {
        self.command.unwrap_or(NameSource::LcSymtab)
    }
    pub(crate) fn failed(&mut self, slice: &Slice, error: &dyn std::fmt::Display) -> String {
        let source = match self.source() {
            NameSource::LcDyldExportsTrie => "LC_DYLD_EXPORTS_TRIE",
            NameSource::LcDyldInfo => "LC_DYLD_INFO",
            NameSource::LcDyldInfoOnly => "LC_DYLD_INFO_ONLY",
            NameSource::LcSymtab => "LC_SYMTAB",
        };
        let mut msg = context(slice, source, self.command_file_offset);
        if let Some(off) = self.dataoff {
            msg.push_str(&format!(
                ", payload at file offset {:#x}",
                slice.offset + u64::from(off)
            ));
        }
        msg.push_str(&format!(": {error}"));
        if self.command.is_some() {
            self.status = ExportStatus::Malformed;
        }
        self.diagnostic = Some(msg.clone());
        msg
    }
}

fn context(slice: &Slice, command: &str, offset: Option<u64>) -> String {
    let mut msg = format!(
        "slice {} ({}), {command}",
        slice.index.unwrap_or(0),
        slice.arch
    );
    if let Some(off) = offset {
        msg.push_str(&format!(" at file offset {off:#x}"));
    }
    msg
}

fn load_commands<'a, M: MachHeader>(
    h: &M,
    endian: M::Endian,
    data: &'a [u8],
    slice: &'a Slice,
) -> Result<impl Iterator<Item = Result<LoadCommandData<'a, M::Endian>>> + use<'a, M>> {
    let mut offset = size_of::<M>();
    let iter = h.load_commands(endian, data, 0).map_err(|e| {
        format!(
            "{}: {e}",
            context(
                slice,
                "load command table",
                Some(slice.offset + offset as u64)
            )
        )
    })?;
    Ok(iter.map(move |result| {
        let c = result.map_err(|err| {
            let cmd = data
                .get(offset..offset + 4)
                .and_then(|b| b.try_into().ok())
                .and_then(|word| name(LoadCommandType(endian.read_u32(word))));
            format!(
                "{}: {err}",
                context(
                    slice,
                    cmd.unwrap_or("load command"),
                    Some(slice.offset + offset as u64)
                )
            )
        })?;
        offset += c.cmdsize() as usize;
        Ok(c)
    }))
}

pub(crate) fn collect<M: MachHeader>(
    m: &MachOFile<'_, M>,
    header: &mut Header,
    starts: &mut BTreeMap<u64, String>,
    warnings: &mut Vec<String>,
    bad_names: usize,
) -> Result<()> {
    let e = m.endian();
    if m.macho_header().filetype(e) == MH_BUNDLE {
        header.kind = "Bundle".into();
    }
    let base = m
        .segments()
        .find(|s| s.name().ok().flatten() == Some("__TEXT"))
        .map(|s| s.address());
    let commands = load_commands(m.macho_header(), e, m.data(), &header.slice)?;
    let mut exports = ExportData {
        status: ExportStatus::Absent,
        command: None,
        command_file_offset: None,
        dataoff: None,
        datasize: None,
        diagnostic: None,
    };
    for c in commands {
        let c = c?;
        let file_offset = header.slice.offset + c.offset();
        if let Some(main) = c.entry_point().map_err(|err| {
            format!(
                "{}: {err}",
                context(&header.slice, "LC_MAIN", Some(file_offset))
            )
        })? {
            header.entry = base.and_then(|b| b.checked_add(main.entryoff.get(e)));
        }
        match c.cmd() {
            LC_SYMTAB if bad_names > 0 => warnings.push(format!(
                "{}: {bad_names} unreadable symbol names",
                context(&header.slice, "LC_SYMTAB", Some(file_offset))
            )),
            LC_DYLD_EXPORTS_TRIE | LC_DYLD_INFO_ONLY | LC_DYLD_INFO => {
                if c.cmd() != LC_DYLD_EXPORTS_TRIE
                    && matches!(exports.command, Some(NameSource::LcDyldExportsTrie))
                {
                    continue;
                }
                exports.command_file_offset = Some(file_offset);
                exports.command = Some(match c.cmd() {
                    LC_DYLD_EXPORTS_TRIE => NameSource::LcDyldExportsTrie,
                    LC_DYLD_INFO_ONLY => NameSource::LcDyldInfoOnly,
                    _ => NameSource::LcDyldInfo,
                });
                let fields = if c.cmd() == LC_DYLD_EXPORTS_TRIE {
                    c.data::<LinkeditDataCommand<_>>()
                        .map(|d| (d.dataoff.get(e), d.datasize.get(e)))
                } else {
                    c.data::<DyldInfoCommand<_>>()
                        .map(|d| (d.export_off.get(e), d.export_size.get(e)))
                };
                exports.diagnostic = None;
                exports.dataoff = None;
                exports.datasize = None;
                match fields {
                    Ok((off, size)) => {
                        exports.dataoff = Some(off);
                        exports.datasize = Some(size);
                        exports.status = if size == 0 {
                            ExportStatus::Empty
                        } else {
                            ExportStatus::Present
                        };
                    }
                    Err(err) => {
                        exports.failed(&header.slice, &err);
                    }
                }
            }
            LC_FUNCTION_STARTS => {
                let Some(base) = base else { continue };
                let location = context(&header.slice, "LC_FUNCTION_STARTS", Some(file_offset));
                match c.data::<LinkeditDataCommand<_>>() {
                    Err(err) => warnings.push(format!("{location}: {err}")),
                    Ok(d) if d.datasize.get(e) > 0 => {
                        let location = format!(
                            "{location}, payload at file offset {:#x}",
                            header.slice.offset + u64::from(d.dataoff.get(e))
                        );
                        match d.function_starts(e, m.data(), base) {
                            Err(err) => warnings.push(format!("{location}: {err}")),
                            Ok(iter) => {
                                for item in iter {
                                    match item {
                                        Ok(a) => {
                                            bounded(starts.len())?;
                                            starts
                                                .entry(a)
                                                .or_insert_with(|| "LC_FUNCTION_STARTS".into());
                                        }
                                        Err(err) => {
                                            warnings.push(format!("{location}: {err}"));
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    if let Some(err) = &exports.diagnostic {
        warnings.push(err.clone());
    }
    header.macho_exports = Some(exports);
    Ok(())
}

fn command<E: Endian>(c: LoadCommandData<'_, E>, e: E, slice: &Slice) -> Value {
    let file_offset = slice.offset + c.offset();
    let mut row = json!({"name":name(c.cmd()),"command":c.cmd().to_string(),"size":c.cmdsize(),"file_offset":file_offset});
    let fields = (|| -> Result<Value> {
        Ok(match c.cmd() {
            LC_SYMTAB => {
                let t = c.data::<SymtabCommand<_>>()?;
                json!({"symoff":t.symoff.get(e),"nsyms":t.nsyms.get(e),"stroff":t.stroff.get(e),"strsize":t.strsize.get(e)})
            }
            LC_ID_DYLIB => {
                let d = &c.data::<DylibCommand<_>>()?.dylib;
                json!({"install_name":String::from_utf8_lossy(c.string(e,d.name)?),"timestamp":d.timestamp.get(e),
                "current_version":format!("{:?}",d.current_version.get(e)),"compatibility_version":format!("{:?}",d.compatibility_version.get(e))})
            }
            LC_BUILD_VERSION => {
                let (b, tools) = c.build_version(e)?.ok_or("missing build version")?;
                bounded(tools.len())?;
                json!({"platform":b.platform.get(e).0,"minos":format!("{:?}",b.minos.get(e)),"sdk":format!("{:?}",b.sdk.get(e)),
                "tools":tools.iter().map(|t|json!({"tool":t.tool.get(e).0,"version":format!("{:?}",t.version.get(e))})).collect::<Vec<_>>()})
            }
            LC_DYLD_EXPORTS_TRIE | LC_FUNCTION_STARTS | LC_DYLD_CHAINED_FIXUPS => {
                let d = c.data::<LinkeditDataCommand<_>>()?;
                json!({"dataoff":d.dataoff.get(e),"datasize":d.datasize.get(e),"payload_file_offset":slice.offset+u64::from(d.dataoff.get(e))})
            }
            LC_DYLD_INFO | LC_DYLD_INFO_ONLY => {
                let d = c.data::<DyldInfoCommand<_>>()?;
                json!({"export_off":d.export_off.get(e),"export_size":d.export_size.get(e),"export_file_offset":slice.offset+u64::from(d.export_off.get(e))})
            }
            _ => Value::Null,
        })
    })();
    match fields {
        Ok(Value::Object(fields)) => row.as_object_mut().unwrap().extend(fields),
        Err(err) => {
            row["diagnostic"] = json!(format!(
                "{}: {err}",
                context(
                    slice,
                    name(c.cmd()).unwrap_or("load command"),
                    Some(file_offset)
                )
            ))
        }
        _ => {}
    }
    row
}

/// On an unreadable nlist command, give the object reader a private view with
/// just that command disabled. All offsets, mapped instructions, identities,
/// and the load-command display still refer to the original bytes.
pub(crate) struct Recovery {
    bytes: Box<[u8]>,
    pub warnings: Vec<String>,
}

fn bad_symtabs<M: MachHeader>(data: &[u8], slice: &Slice) -> Result<Vec<(usize, String)>> {
    let h = M::parse(data, 0)?;
    let e = h.endian()?;
    let commands = load_commands(h, e, data, slice)?;
    let mut bad = Vec::new();
    for c in commands {
        let c = c?;
        if c.cmd() == LC_SYMTAB {
            let error = c
                .data::<SymtabCommand<_>>()
                .and_then(|d| d.symbols::<M, _>(e, data))
                .err();
            if let Some(err) = error {
                bounded(bad.len())?;
                bad.push((
                    usize::try_from(c.offset())?,
                    format!(
                        "{}: {err}",
                        context(slice, "LC_SYMTAB", Some(slice.offset + c.offset()))
                    ),
                ));
            }
        }
    }
    Ok(bad)
}

pub(crate) fn parse_object<'a>(
    data: &'a [u8],
    slice: &Slice,
    view: &'a std::sync::OnceLock<Recovery>,
) -> Result<object::File<'a>> {
    if let Some(r) = view.get() {
        return Ok(object::File::parse(r.bytes.as_ref())?);
    }
    let err = match object::File::parse(data) {
        Ok(f) => return Ok(f),
        Err(err) => err,
    };
    let bad = match object::FileKind::parse(data) {
        Ok(object::FileKind::MachO32) => {
            bad_symtabs::<MachHeader32<object::Endianness>>(data, slice)?
        }
        Ok(object::FileKind::MachO64) => {
            bad_symtabs::<MachHeader64<object::Endianness>>(data, slice)?
        }
        _ => return Err(err.into()),
    };
    if bad.is_empty() {
        return Err(err.into());
    }
    if data.len() > 256 << 20 {
        return Err(format!(
            "{}. Slice exceeds the 256 MiB symbol-table recovery limit",
            bad[0].1
        )
        .into());
    }
    let mut bytes = data.to_vec().into_boxed_slice();
    let mut warnings = Vec::new();
    for (offset, message) in bad {
        bytes[offset..offset + 4].fill(0);
        warnings.push(message);
    }
    let _ = view.set(Recovery { bytes, warnings });
    Ok(object::File::parse(view.get().unwrap().bytes.as_ref())?)
}

pub(crate) fn commands(data: &[u8], header: &Header) -> Result<Value> {
    fn rows<M: MachHeader>(data: &[u8], slice: &Slice) -> Result<Value> {
        let h = M::parse(data, 0)?;
        let endian = h.endian()?;
        let commands = load_commands(h, endian, data, slice)?;
        let mut rows = Vec::new();
        for c in commands {
            let c = c?;
            bounded(rows.len())?;
            rows.push(command(c, endian, slice));
        }
        Ok(Value::Array(rows))
    }
    if header.bits == 64 {
        rows::<MachHeader64<object::Endianness>>(data, &header.slice)
    } else {
        rows::<MachHeader32<object::Endianness>>(data, &header.slice)
    }
}
