//! Host implementation of the version-one metadata extension ABI.
use crate::{
    Result, cli::COMMANDS, components::Components, image::Image, metadata::MetadataParser,
};
use libloading::Library;
use serde_json::Value;
use std::{ffi::c_void, path::Path, slice};

#[repr(C)]
#[derive(Clone, Copy)]
struct Bytes {
    data: *const u8,
    len: usize,
}
impl From<&[u8]> for Bytes {
    fn from(bytes: &[u8]) -> Self {
        Self {
            data: bytes.as_ptr(),
            len: bytes.len(),
        }
    }
}
#[repr(C)]
struct ImageView {
    version: u32,
    size: u32,
    data: Bytes,
    arch: Bytes,
    format: Bytes,
    offset: u64,
    entry: u64,
    has_entry: u8,
    bits: u8,
    big_endian: u8,
}
type Write = unsafe extern "C" fn(*mut c_void, *const u8, usize) -> i32;
type Inspect = unsafe extern "C" fn(*const ImageView, Write, *mut c_void) -> i32;
#[repr(C)]
struct Header {
    version: u32,
    size: u32,
}
#[repr(C)]
struct Descriptor {
    header: Header,
    command: Bytes,
    inspect: Option<Inspect>,
}
struct Extension {
    inspect: Inspect,
    _library: Library,
}
struct Output {
    bytes: Vec<u8>,
    failed: bool,
}

unsafe extern "C" fn write(context: *mut c_void, data: *const u8, len: usize) -> i32 {
    // The host supplies the context for this synchronous callback. The plugin owns its input span.
    let out = unsafe { &mut *context.cast::<Output>() };
    if out.failed || len > (16 << 20) - out.bytes.len() || (data.is_null() && len != 0) {
        out.failed = true;
        return -1;
    }
    if len != 0 {
        if out.bytes.try_reserve(len).is_err() {
            out.failed = true;
            return -1;
        }
        out.bytes
            .extend_from_slice(unsafe { slice::from_raw_parts(data, len) });
    }
    0
}
impl MetadataParser for Extension {
    fn inspect(&self, image: &Image) -> Result<Value> {
        let header = &image.header;
        let view = ImageView {
            version: 1,
            size: size_of::<ImageView>() as u32,
            data: image.data().into(),
            arch: header.arch.as_bytes().into(),
            format: header.format.as_bytes().into(),
            offset: header.slice.offset,
            entry: header.entry.unwrap_or_default(),
            has_entry: header.entry.is_some().into(),
            bits: header.bits,
            big_endian: header.big_endian.into(),
        };
        let mut out = Output {
            bytes: Vec::new(),
            failed: false,
        };
        let result = unsafe { (self.inspect)(&view, write, (&raw mut out).cast()) };
        if out.failed {
            return Err("plugin output was invalid or exceeded 16 MiB".into());
        }
        if result != 0 {
            return Err(format!("plugin inspection failed with status {result}").into());
        }
        Ok(serde_json::from_slice(&out.bytes)?)
    }
}

/// Load a user-selected native extension. Its code and transitive native libraries must be trusted.
///
/// # Safety
/// The library must implement the callback, lifetime and threading contract in veyra_plugin.h.
pub unsafe fn register(components: &mut Components, path: &Path) -> Result<()> {
    let path = path.canonicalize()?;
    let library = unsafe { Library::new(path)? };
    let initialize =
        unsafe { library.get::<unsafe extern "C" fn() -> *const Header>(b"vra_plugin_v1\0")? };
    let ptr = unsafe { initialize() };
    let header = unsafe { ptr.as_ref() }.ok_or("null plugin descriptor")?;
    if header.version != 1 || (header.size as usize) < size_of::<Descriptor>() {
        return Err("incompatible native plugin descriptor".into());
    }
    // Read only the known prefix. A compatible plugin may append fields.
    let descriptor = unsafe { &*ptr.cast::<Descriptor>() };
    let name = descriptor.command;
    if name.data.is_null() || !(1..=64).contains(&name.len) {
        return Err("invalid plugin command length".into());
    }
    let bytes = unsafe { slice::from_raw_parts(name.data, name.len) };
    if !bytes[0].is_ascii_lowercase()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
    {
        return Err("invalid plugin command name".into());
    }
    let command = std::str::from_utf8(bytes)?;
    if COMMANDS.contains(&command)
        || matches!(command, "version" | "shell" | "exit")
        || components.metadata.contains_key(command)
    {
        return Err(format!("duplicate plugin command {command}").into());
    }
    let inspect = descriptor.inspect.ok_or("plugin provides no inspector")?;
    components.metadata.insert(
        command.to_owned(),
        Box::new(Extension {
            inspect,
            _library: library,
        }),
    );
    Ok(())
}
