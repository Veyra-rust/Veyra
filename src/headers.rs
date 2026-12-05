use crate::Result;
use object::{
    Object,
    read::{
        coff::CoffHeader,
        elf::{ElfFile, FileHeader},
        macho::{MachHeader, MachOFile},
        pe::{ImageNtHeaders, ImageOptionalHeader, PeFile},
    },
};
use serde_json::{Value, json};
fn elf<E: FileHeader>(f: &ElfFile<'_, E>) -> Value {
    elf_header(f.elf_header(), f.endian())
}
pub(crate) fn elf_header<E: FileHeader>(h: &E, e: E::Endian) -> Value {
    json!({"machine":h.e_machine(e).0,"type":h.e_type(e).0,"entry":h.e_entry(e).into(),"program_table_offset":h.e_phoff(e).into(),"program_header_count":h.e_phnum(e),"section_table_offset":h.e_shoff(e).into(),"section_count":h.e_shnum(e),"header_size":h.e_ehsize(e),"program_record_size":h.e_phentsize(e),"section_record_size":h.e_shentsize(e)})
}
fn mach<M: MachHeader>(f: &MachOFile<'_, M>) -> Result<Value> {
    let h = f.macho_header();
    let e = f.endian();
    Ok(
        json!({"magic":h.magic(),"cpu_type":h.cputype(e).0,"cpu_subtype":h.cpusubtype(e).0,"file_type":h.filetype(e).0,"command_count":h.ncmds(e),"command_bytes":h.sizeofcmds(e),"flags":h.flags(e).0,"uuid":f.mach_uuid()?}),
    )
}
fn coff<C: CoffHeader>(h: &C) -> Value {
    json!({"machine":h.machine().0,"section_count":h.number_of_sections(),"symbol_table_offset":h.pointer_to_symbol_table(),"symbol_count":h.number_of_symbols()})
}
fn pe<P: ImageNtHeaders>(f: &PeFile<'_, P>) -> Value {
    let h = f.nt_headers().optional_header();
    let mut v = coff(f.nt_headers().file_header());
    v["optional_header"] = json!({"image_base":h.image_base(),"subsystem":h.subsystem().0,"entry_rva":h.address_of_entry_point(),"image_size":h.size_of_image(),"file_alignment":h.file_alignment(),"section_alignment":h.section_alignment()});
    v
}
pub(crate) fn inspect(f: &object::File<'_>) -> Result<Value> {
    Ok(match f {
        object::File::Elf32(f) => elf(f),
        object::File::Elf64(f) => elf(f),
        object::File::MachO32(f) => mach(f)?,
        object::File::MachO64(f) => mach(f)?,
        object::File::Pe32(f) => pe(f),
        object::File::Pe64(f) => pe(f),
        object::File::Coff(f) => coff(f.coff_header()),
        object::File::CoffBig(f) => coff(f.coff_header()),
        _ => return Err("unsupported header format".into()),
    })
}
