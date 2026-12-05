//! Static, file-backed binary comprehension. The analysis library never executes the input.
pub mod image;
pub mod metadata;
pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T> = std::result::Result<T, Error>;
pub fn number(s: &str) -> Result<u64> {
    Ok(if let Some(s) = s.strip_prefix("0x") {
        u64::from_str_radix(s, 16)?
    } else {
        s.parse()?
    })
}
pub fn bounded(n: usize) -> Result<()> {
    if n & 1023 == 0 {
        analysis::checkpoint()?
    }
    if n >= 1_000_000 {
        Err("record limit of one million reached".into())
    } else {
        Ok(())
    }
}
pub mod analysis;
pub mod arm;
pub mod cli;
pub mod decode;
pub mod engine;
pub mod frame;
pub mod graph;
pub mod ir;
pub mod jump_table;
pub mod plugin;
pub mod project;
pub mod render;
pub mod returns;
pub mod shell;

pub mod calls;
mod codeview;
pub mod components;
mod debug_types;
mod discovery;
mod dwarf;
mod headers;
pub mod macho;
mod runtime;
pub mod types;
