use crate::{
    Result, analysis, components::Components, engine::Engine, image::LoadOptions, metadata, number,
};
use serde_json::{Value, json};
use std::{io::Write, path::PathBuf};
pub const COMMANDS: &[&str] = &[
    "open",
    "info",
    "headers",
    "sections",
    "segments",
    "slices",
    "map",
    "symbols",
    "imports",
    "exports",
    "libraries",
    "commands",
    "fixups",
    "pac",
    "debug",
    "types",
    "signature",
    "metadata",
    "relocations",
    "strings",
    "functions",
    "disasm",
    "decompile",
    "ir",
    "cfg",
    "callgraph",
    "xrefs",
    "seek",
    "rename",
    "comment",
    "annotations",
    "history",
    "save",
    "set",
    "help",
    "quit",
];
pub const HELP: &str = "vra <command> <file> [options]
vra [--start-address ADDRESS] [--stop-address ADDRESS] <file>    linear disassembly with either bound
vra open [file] [options]              interactive shell or commands on stdin

Inspect     info  headers  sections  segments  slices  symbols  imports  exports  libraries
            commands  fixups  pac  metadata  relocations  debug  strings
Analyze     functions  disasm  ir  cfg  decompile  callgraph  xrefs  types  signature
Navigate    --function NAME|ADDRESS, --at ADDRESS, --symbol NAME, map --file-offset N
Range       disasm --start-address ADDRESS (inclusive), --stop-address ADDRESS (exclusive)
Input       --arch NAME, --slice INDEX (Mach-O), --raw, --base ADDRESS, --snapshot
Analysis    --workers N, --max-instructions N, --linear, --source, --debug-file FILE, --unoptimized
Output      --format text|json, --json, --filter TEXT, --limit N, --min-length N
Project     --project FILE, --cache-stats (stderr)
Extensions  --plugin FILE (repeatable, trusted native metadata plugin)
Shell       open FILE, seek NAME|ADDRESS, rename [ADDRESS] NAME,
            comment [ADDRESS] TEXT, set workers|budget|format VALUE, history, save, quit
Addresses accept decimal or 0x-prefixed hexadecimal.";
pub fn write_help<'a>(out: &mut impl Write, commands: impl Iterator<Item = &'a str>) -> Result<()> {
    writeln!(out, "{HELP}")?;
    let mut commands = commands.peekable();
    if commands.peek().is_some() {
        write!(out, "Plugins")?;
        for command in commands {
            write!(out, "  {command}")?;
        }
        writeln!(out)?;
    }
    Ok(())
}
#[derive(Clone)]
pub struct Options {
    pub load: LoadOptions,
    pub input_mode: crate::image::InputMode,
    pub db: Option<PathBuf>,
    pub plugins: Vec<PathBuf>,
    pub json: bool,
    pub at: Option<String>,
    pub start_address: Option<u64>,
    pub stop_address: Option<u64>,
    pub workers: usize,
    pub budget: usize,
    pub limit: usize,
    pub min: usize,
    pub filter: Option<String>,
    pub linear: bool,
    pub source: bool,
    pub debug_file: Option<PathBuf>,
    pub file_offset: Option<u64>,
    pub opt: bool,
    pub stats: bool,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            load: LoadOptions::default(),
            input_mode: crate::image::InputMode::Mapped,
            db: None,
            plugins: Vec::new(),
            json: false,
            at: None,
            start_address: None,
            stop_address: None,
            workers: std::thread::available_parallelism().map_or(1, |n| n.get().min(8)),
            budget: 8192,
            limit: 1_000_000,
            min: 4,
            filter: None,
            linear: false,
            source: false,
            debug_file: None,
            file_offset: None,
            opt: true,
            stats: false,
        }
    }
}
impl Options {
    pub fn components(&self) -> Result<Components> {
        let mut components = Components::default();
        for path in &self.plugins {
            // The caller explicitly selected this trusted, in-process native extension.
            unsafe {
                crate::plugin::register(&mut components, path)?;
            }
        }
        Ok(components)
    }
    pub fn has_range(&self) -> bool {
        self.start_address.is_some() || self.stop_address.is_some()
    }
    pub fn validate_range(&self, cmd: &str) -> Result<()> {
        if self.has_range() && cmd != "disasm" {
            return Err("usage: address bounds apply only to disasm".into());
        }
        if self.start_address.is_some() && self.at.is_some() {
            return Err(
                "usage: choose one start using --start-address, --function, --symbol or --at"
                    .into(),
            );
        }
        Ok(())
    }
}
pub fn parse(
    args: impl IntoIterator<Item = String>,
    mut o: Options,
) -> Result<(Vec<String>, Options)> {
    let mut args = args.into_iter();
    let mut free = vec![];
    while let Some(a) = args.next() {
        let (flag, inline) = a
            .split_once('=')
            .map_or((a.as_str(), None), |(k, v)| (k, Some(v)));
        if matches!(flag, "--start-address" | "--stop-address") {
            let value = inline
                .map(str::to_owned)
                .or_else(|| args.next())
                .ok_or_else(|| format!("{flag} requires an address"))?;
            let address =
                number(&value).map_err(|_| format!("invalid address for {flag}: {value}"))?;
            let bound = if flag == "--start-address" {
                &mut o.start_address
            } else {
                &mut o.stop_address
            };
            if bound.replace(address).is_some() {
                return Err(format!("{flag} specified twice").into());
            }
            continue;
        }
        let mut value = || args.next().ok_or_else(|| format!("{a} requires a value"));
        let mut count = |max| -> Result<usize> {
            let n = number(&value()?)?;
            if n == 0 || n > max {
                return Err(format!("{a} must be in 1..={max}").into());
            }
            Ok(n as usize)
        };
        match a.as_str() {
            "--json" => o.json = true,
            "--format" => {
                o.json = match value()?.as_str() {
                    "json" => true,
                    "text" => false,
                    _ => return Err("format must be text or json".into()),
                }
            }
            "--debug-file" => {
                o.debug_file = Some(value()?.into());
                o.source = true
            }
            "--file-offset" => o.file_offset = Some(number(&value()?)?),
            "--raw" => o.load.raw = true,
            "--snapshot" => o.input_mode = crate::image::InputMode::Snapshot,
            "--arch" => {
                let arch = value()?;
                o.load.arch = Some(if arch == "x86_64" {
                    "x86-64".into()
                } else {
                    arch
                });
            }
            "--slice" => o.load.slice = Some(usize::try_from(number(&value()?)?)?),
            "--base" => o.load.base = number(&value()?)?,
            "--plugin" => o.plugins.push(value()?.into()),
            "--project" => o.db = Some(value()?.into()),
            "--workers" => o.workers = count(128)?,
            "--max-instructions" => o.budget = count(100000)?,
            "--limit" => o.limit = count(1_000_000)?,
            "--min-length" => o.min = count(4096)?,
            "--function" | "--symbol" | "--at" => o.at = Some(value()?),
            "--filter" => o.filter = Some(value()?),
            "--linear" => o.linear = true,
            "--source" => o.source = true,
            "--unoptimized" => o.opt = false,
            "--cache-stats" => o.stats = true,
            "--" => {
                free.extend(args);
                break;
            }
            "-h" | "--help" => free.insert(0, "help".into()),
            "-V" | "--version" => free.insert(0, "version".into()),
            _ if a.starts_with('-') => return Err(format!("unknown option {a}").into()),
            _ => free.push(a),
        }
    }
    Ok((free, o))
}
pub fn address(e: &Engine, o: &Options, seek: Option<u64>) -> Result<u64> {
    if let Some(v) = &o.at {
        match e.resolve(v) {
            Err(_) if e.image.header.format == "Pe" && o.debug_file.is_some() => {
                crate::codeview::Companion::open(
                    &e.image,
                    o.debug_file.as_ref().unwrap(),
                    o.input_mode,
                )?
                .resolve(v)
            }
            other => other,
        }
    } else {
        seek.or(e.image.header.entry)
            .or_else(|| e.image.starts.keys().next().copied())
            .ok_or_else(|| "choose a function or address with --function or --at".into())
    }
}
pub fn query(e: &mut Engine, cmd: &str, o: &Options, seek: Option<u64>) -> Result<Value> {
    o.validate_range(cmd)?;
    let result = match cmd {
        "types" => debug_declarations(e, o, None)?,
        "map" => metadata::mappings(
            &e.image,
            if o.file_offset.is_none() {
                Some(address(e, o, seek)?)
            } else {
                None
            },
            o.file_offset,
        )?,
        "functions" => {
            let index = e.index(o.budget, o.workers)?;
            json!(
                index
                    .functions
                    .into_iter()
                    .map(|mut f| {
                        f.name = e.name(f.address);
                        f
                    })
                    .collect::<Vec<_>>()
            )
        }
        "callgraph" | "xrefs" => {
            let mut rows = if cmd == "callgraph" {
                e.index(o.budget, o.workers)?
                    .references
                    .into_iter()
                    .filter(|l| matches!(l.reference.kind.as_str(), "call" | "tail_call_candidate"))
                    .collect()
            } else {
                let to = match o.at.as_deref() {
                    Some(s) => e.resolve(s).ok(),
                    None => Some(address(e, o, seek)?),
                };
                e.xrefs(to, o.at.as_deref(), o.budget, o.workers)?
            };
            for link in &mut rows {
                if let Some(a) = link.reference.to
                    && link
                        .reference
                        .import_stub
                        .as_ref()
                        .is_none_or(|s| s.symbol.is_none())
                    && let Some(name) = e.names.get(&a)
                {
                    link.reference.symbol = Some(name.clone());
                }
            }
            json!(rows)
        }
        "signature" => {
            let a = address(e, o, seek)?;
            let recorded = if e.image.header.segment_recovery && o.debug_file.is_none() {
                Value::Null
            } else if e.image.header.kind == "Relocatable" && o.debug_file.is_none() {
                json!([])
            } else {
                debug_declarations(e, o, Some(a))?
            };
            match e
                .function(a, o.budget)
                .and_then(|f| query_ir(e, &f, o, o.opt))
            {
                Ok(p) => {
                    let mut result =
                        json!({"address":a,"recorded":recorded,"inferred":p.signature});
                    if !p.object_parameters.is_empty() {
                        result["object_parameters"] = json!(p.object_parameters);
                    }
                    if !p.object_callers.is_empty() {
                        result["object_callers"] = json!(p.object_callers);
                    }
                    if !p.stack_parameters.is_empty() {
                        result["stack_parameters"] = json!(p.stack_parameters);
                    }
                    if !p.stack_callers.is_empty() {
                        result["stack_callers"] = json!(p.stack_callers);
                    }
                    if let Some(storage) = p.result_storage {
                        result["result_storage"] = json!(storage);
                    }
                    if let Some(r) = p.return_evidence {
                        result["return_evidence"] = json!(r);
                    }
                    if let Some(d) = p.declaration {
                        result["declaration"] = json!(d);
                    }
                    result
                }
                Err(err) if recorded.as_array().is_some_and(|items| !items.is_empty()) => {
                    analysis::checkpoint()?;
                    json!({"address":a,"recorded":recorded,"inferred":null,"diagnostics":[err.to_string()]})
                }
                Err(err) => return Err(err),
            }
        }
        "disasm" | "decompile" | "cfg" | "ir" => {
            let a = match o.start_address {
                Some(start) => start,
                None => address(e, o, seek)?,
            };
            if cmd == "disasm" && (o.linear || o.has_range()) {
                if o.stop_address.is_some_and(|stop| stop <= a) {
                    return Err(format!(
                        "usage: --stop-address must be greater than the start address {a:#x}"
                    )
                    .into());
                }
                let mut d = e.components.decoder(&e.image, a)?;
                let scan = analysis::linear_range(
                    d.as_mut(),
                    &e.image,
                    a,
                    o.stop_address,
                    o.budget.min(o.limit),
                )?;
                json!({
                    "instructions": disassembly(e,scan.instructions.iter(),o)?,
                    "mode": "linear",
                    "start_address": a,
                    "stop_address": o.stop_address,
                    "next_address": scan.next_address,
                    "stop_reason": scan.stop_reason,
                })
            } else {
                let mut f = e.function(a, o.budget)?;
                for r in &mut f.references {
                    if let Some(a) = r.to
                        && r.import_stub.as_ref().is_none_or(|s| s.symbol.is_none())
                        && e.names.contains_key(&a)
                    {
                        r.symbol = Some(e.name(a));
                    }
                }
                match cmd {
                    "cfg" => {
                        json!({"entry":a,"blocks":f.blocks.iter().map(|b| {
                            let mut row = json!({"address":b.address,"end":b.instructions.last().unwrap().end(),"edges":b.edges});
                            if let Some(table) = &b.jump_table { row["jump_table"] = json!(table); }
                            row
                        }).collect::<Vec<_>>(),"graph":f.graph,"diagnostics":f.diagnostics})
                    }
                    "disasm" => {
                        json!({"instructions":disassembly(e,f.blocks.iter().flat_map(|b|&b.instructions),o)?,"diagnostics":f.diagnostics,"mode":"recursive"})
                    }
                    _ => {
                        let frame_view = cmd == "decompile"
                            && o.opt
                            && e.image.header.format == "MachO"
                            && matches!(f.arch.as_str(), "arm64" | "arm64e");
                        let p = query_ir(e, &f, o, o.opt && !frame_view)?;
                        if cmd == "ir" {
                            json!(p)
                        } else {
                            let declarations = if o.source {
                                Some(debug_declarations(e, o, Some(a))?)
                            } else {
                                None
                            };
                            let mut name = if !e.names.contains_key(&a)
                                && let Some(d) = &p.declaration
                            {
                                d.name.clone()
                            } else {
                                e.name(a)
                            };
                            if !e.names.contains_key(&a)
                                && e.image.name(a).is_none()
                                && let Some([decl]) = declarations
                                    .as_ref()
                                    .and_then(Value::as_array)
                                    .map(Vec::as_slice)
                                && decl["address"].as_u64() == Some(a)
                                && let Some(recorded) = decl["name"].as_str()
                            {
                                name = recorded.to_owned();
                            }
                            let rendered = if frame_view {
                                e.components.renderer.render_macho(
                                    &f,
                                    p,
                                    &name,
                                    &e.components.passes,
                                )
                            } else {
                                e.components.renderer.render(&f, &p, &name)
                            };
                            let mut output = json!(rendered);
                            if let Some(declarations) = declarations {
                                output["recorded_signatures"] = declarations;
                            }
                            output
                        }
                    }
                }
            }
        }
        "strings" => metadata::strings(
            &e.image,
            o.min,
            if o.filter.is_some() {
                1_000_000
            } else {
                o.limit
            },
        )?,
        "annotations" => json!({"names":e.names,"comments":e.comments}),
        _ => {
            if let Some(parser) = e.components.metadata.get(cmd) {
                parser.inspect(&e.image)?
            } else {
                metadata::inspect(&e.image, cmd)?
            }
        }
    };
    Ok(result)
}
fn query_ir(
    e: &mut Engine,
    f: &analysis::Function,
    o: &Options,
    opt: bool,
) -> Result<crate::ir::Program> {
    let debug = if e.image.header.format == "MachO" && f.arch.starts_with("arm64") {
        o.debug_file
            .as_ref()
            .map(|p| metadata::debug_companion_with_mode(&e.image, p, o.input_mode))
            .transpose()?
    } else {
        None
    };
    e.ir_with_debug(f, o.budget, opt, debug.as_ref())
}
fn debug_declarations(e: &Engine, o: &Options, address: Option<u64>) -> Result<Value> {
    if let Some(file) = &o.debug_file
        && e.image.header.format == "Pe"
    {
        return crate::codeview::Companion::open(&e.image, file, o.input_mode)?
            .declarations(address);
    }
    let companion = o
        .debug_file
        .as_ref()
        .map(|p| crate::dwarf::Companion::open(&e.image, p, o.input_mode))
        .transpose()?;
    let image = match &companion {
        Some(crate::dwarf::Companion::Split(map)) => {
            return crate::debug_types::Index::split(&e.image, map, address);
        }
        Some(crate::dwarf::Companion::Linked(image)) => image.as_ref(),
        None => &e.image,
    };
    if image.header.format == "Raw" {
        return Ok(json!([]));
    }
    if image.header.kind == "Relocatable" {
        return Err("DWARF declaration lookup requires a linked image".into());
    }
    let index = crate::debug_types::Index::read(image, address)?;
    Ok(Value::Array(index.rows(address)))
}
fn disassembly<'a>(
    e: &Engine,
    it: impl Iterator<Item = &'a crate::decode::Instruction>,
    o: &Options,
) -> Result<Vec<Value>> {
    let pdb = if let Some(file) = &o.debug_file
        && e.image.header.format == "Pe"
    {
        Some(crate::codeview::Companion::open(
            &e.image,
            file,
            o.input_mode,
        )?)
    } else {
        None
    };
    let companion = o
        .debug_file
        .as_ref()
        .filter(|_| pdb.is_none())
        .map(|p| crate::dwarf::Companion::open(&e.image, p, o.input_mode))
        .transpose()?;
    let source_image = match &companion {
        Some(crate::dwarf::Companion::Split(map)) => {
            crate::dwarf::visit_split(&e.image, map, |_, _| Ok(()))?;
            &e.image
        }
        Some(crate::dwarf::Companion::Linked(image)) => image.as_ref(),
        None => &e.image,
    };
    let source = if o.source && pdb.is_none() {
        Some(metadata::SourceMap::new(source_image)?)
    } else {
        None
    };
    // PDB line resolution translates the requested VAs and scans each contributing module once.
    let mut out = vec![];
    for i in it {
        let mut row = json!(i);
        if let Some(a) = i.target
            && (e.names.contains_key(&a) || e.image.name(a).is_some())
        {
            row["symbol"] = json!(e.name(a))
        }
        if let Some(stub) = crate::macho::stubs::call(&e.image, i) {
            if let Some(name) = &stub.symbol {
                row["symbol"] = json!(name);
            }
            row["import_stub"] = json!(stub);
        }
        if let Some(comment) = e.comments.get(&i.address) {
            row["comment"] = json!(comment)
        }
        if let Some(s) = &source {
            row["source"] = json!(s.location(i.address)?)
        }
        out.push(row)
    }
    if let Some(pdb) = pdb {
        let locations = pdb.locations(out.iter().filter_map(|r| r["address"].as_u64()))?;
        for row in &mut out {
            row["source"] = row["address"]
                .as_u64()
                .and_then(|va| locations.get(&va))
                .cloned()
                .unwrap_or(Value::Null);
        }
    }
    Ok(out)
}
fn trim(rows: &mut Vec<Value>, o: &Options) {
    if let Some(s) = &o.filter {
        rows.retain(|v| v.to_string().contains(s))
    }
    rows.truncate(o.limit)
}
fn printable(v: &str) -> String {
    v.chars()
        .flat_map(|c| {
            if c.is_control() {
                c.escape_default().collect::<Vec<_>>()
            } else {
                vec![c]
            }
        })
        .collect()
}

/// Write large built-in listings incrementally, sharing the same row format as materialized queries.
pub fn write_query(
    w: &mut impl Write,
    e: &mut Engine,
    cmd: &str,
    o: &Options,
    seek: Option<u64>,
) -> Result<()> {
    if !matches!(cmd, "symbols" | "sections" | "strings") || e.components.metadata.contains_key(cmd)
    {
        let v = query(e, cmd, o, seek).map_err(|err| -> crate::Error {
            if e.image.header.slices.is_empty()
                || err.to_string().starts_with("slice ")
                || err.to_string().starts_with("usage:")
            {
                return err;
            }
            let slice = &e.image.header.slice;
            format!(
                "slice {} ({}) at file offset {:#x}: {err}",
                slice.index.unwrap_or(0),
                slice.arch,
                slice.offset
            )
            .into()
        })?;
        return print(w, cmd, v, o);
    }
    if matches!(cmd, "symbols" | "sections") {
        e.image.require_sections()?;
    }
    o.validate_range(cmd)?;
    if o.json {
        write!(w, "[")?;
    }
    let mut count = 0;
    let mut emit = |v: Value| -> Result<bool> {
        if o.filter
            .as_ref()
            .is_some_and(|s| !v.to_string().contains(s))
        {
            return Ok(true);
        }
        if o.json {
            if count != 0 {
                write!(w, ",")?;
            }
            serde_json::to_writer(&mut *w, &v)?;
        } else {
            row(w, &v)?;
        }
        count += 1;
        Ok(count < o.limit)
    };
    if o.limit > 0 {
        match cmd {
            "strings" => metadata::visit_strings(&e.image, o.min, emit)?,
            "symbols" => {
                for s in &e.image.symbols {
                    analysis::checkpoint()?;
                    if !emit(json!(s))? {
                        break;
                    }
                }
            }
            _ => {
                for s in &e.image.sections {
                    analysis::checkpoint()?;
                    if !emit(json!(s))? {
                        break;
                    }
                }
            }
        }
    }
    if o.json {
        writeln!(w, "]")?;
    }
    Ok(())
}
fn cell(k: &str, v: &Value) -> String {
    if v.is_null() {
        return "?".into();
    }
    if matches!(
        k,
        "address"
            | "entry"
            | "from"
            | "to"
            | "target_address"
            | "file_offset"
            | "physical_address"
            | "function"
    ) && let Some(a) = v.as_u64()
    {
        return format!("{a:#x}");
    }
    v.as_str().map_or_else(|| v.to_string(), printable)
}
fn row(w: &mut impl Write, v: &Value) -> std::io::Result<()> {
    if let Some(map) = v.as_object() {
        let mut first = true;
        for (k, v) in map {
            if !first {
                write!(w, "  ")?
            }
            first = false;
            write!(w, "{k}={}", cell(k, v))?
        }
        writeln!(w)
    } else {
        writeln!(w, "{}", cell("", v))
    }
}
fn ir_expr(v: &Value) -> String {
    let a = &v["args"];
    if v["op"] == "apply" {
        let args = a[1]
            .as_array()
            .into_iter()
            .flatten()
            .map(ir_expr)
            .collect::<Vec<_>>();
        format!("{}({})", a[0].as_str().unwrap_or("?"), args.join(", "))
    } else if v["op"] == "unknown" {
        format!("unknown({})", cell("", a))
    } else {
        cell("", a)
    }
}
pub fn print(w: &mut impl Write, cmd: &str, mut v: Value, o: &Options) -> Result<()> {
    if let Some(rows) = v.as_array_mut() {
        trim(rows, o)
    } else if cmd == "disasm"
        && let Some(rows) = v["instructions"].as_array_mut()
    {
        trim(rows, o)
    }
    if o.json {
        serde_json::to_writer(&mut *w, &v)?;
        writeln!(w)?;
        return Ok(());
    }
    if cmd == "decompile" {
        for l in v["lines"].as_array().into_iter().flatten() {
            writeln!(w, "{}", l["text"].as_str().unwrap_or(""))?
        }
    } else if cmd == "disasm" {
        for i in v["instructions"].as_array().into_iter().flatten() {
            write!(
                w,
                "{:#018x}  {:9} {}",
                i["address"].as_u64().unwrap(),
                i["mnemonic"].as_str().unwrap(),
                i["arguments"].as_str().unwrap()
            )?;
            for k in ["symbol", "relocation", "comment", "source"] {
                if !i[k].is_null() {
                    write!(w, "  ; {}", cell(k, &i[k]))?
                }
            }
            if let Some(library) = i["import_stub"]["library"].as_str() {
                write!(w, "  ; {}", printable(library))?;
            }
            writeln!(w)?
        }
        if let Some(stop) = o.stop_address
            && let Some(next) = v["next_address"].as_u64()
            && next < stop
        {
            writeln!(
                w,
                "/* stopped at {next:#x}: {} */",
                cell("", &v["stop_reason"])
            )?;
        }
    } else if cmd == "ir" || cmd == "cfg" {
        writeln!(w, "function {:#x}", v["entry"].as_u64().unwrap_or_default())?;
        for b in v["blocks"].as_array().into_iter().flatten() {
            writeln!(w, "block {:#x}", b["address"].as_u64().unwrap_or_default())?;
            for n in b["nodes"].as_array().into_iter().flatten() {
                if let Some(call) = n.get("call") {
                    let inputs = n["expr"]["args"][1]
                        .as_array()
                        .ok_or("missing call operands")?;
                    let values = inputs
                        .iter()
                        .skip(1)
                        .map(ir_expr)
                        .collect::<Vec<_>>()
                        .join(", ");
                    let result = call["result_ssa"]
                        .as_str()
                        .map(|r| format!("{r} = "))
                        .unwrap_or_default();
                    writeln!(
                        w,
                        "  {}  {result}{}({values})  [memory {}, {}]",
                        cell("", &n["id"]),
                        cell("", &call["name"]),
                        ir_expr(&inputs[0]),
                        cell("", &call["provenance"])
                    )?;
                    continue;
                }
                let name = n["dest"]
                    .as_str()
                    .unwrap_or(n["kind"].as_str().unwrap_or("?"));
                writeln!(
                    w,
                    "  {}  {name} = {}  [{} bits]  {}",
                    cell("", &n["id"]),
                    ir_expr(&n["expr"]),
                    n["expr"]["bits"],
                    n["text"].as_str().map(printable).unwrap_or_default()
                )?;
            }
            for edge in b["edges"].as_array().into_iter().flatten() {
                writeln!(
                    w,
                    "  {} -> {}",
                    cell("", &edge["kind"]),
                    edge.get("target_expression")
                        .map(ir_expr)
                        .unwrap_or_else(|| cell("address", &edge["target"]))
                )?;
            }
        }
        if let Some(evidence) = v.get("return_evidence") {
            let ty = evidence["declared_type"]["name"]
                .as_str()
                .unwrap_or("unknown");
            writeln!(
                w,
                "source return type {ty} {}",
                evidence["declaration_provenance"].as_str().unwrap_or("")
            )?;
            for exit in evidence["exits"].as_array().into_iter().flatten() {
                writeln!(
                    w,
                    "  return at {:#x}: {} = {} ({})",
                    exit["instruction"].as_u64().unwrap_or_default(),
                    evidence["register"].as_str().unwrap_or("x0"),
                    ir_expr(&exit["value"]),
                    cell("", &exit["origin"])
                )?;
                for member in exit["members"].as_array().into_iter().flatten() {
                    writeln!(
                        w,
                        "    {} {} = {}",
                        member["abi_register"].as_str().unwrap_or("?"),
                        member["field"].as_str().unwrap_or(""),
                        ir_expr(&member["value"])
                    )?;
                }
                if let Some(condition) = exit.get("condition") {
                    writeln!(
                        w,
                        "    {}-bit zero test at {:#x}",
                        condition["bits"],
                        condition["instruction"].as_u64().unwrap_or_default()
                    )?;
                }
                let defs = exit["definition_instructions"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_u64)
                    .map(|pc| format!("{pc:#x}"))
                    .collect::<Vec<_>>();
                if !defs.is_empty() {
                    writeln!(w, "    defined at {}", defs.join(", "))?;
                }
            }
            if let Some(d) = evidence["caller_diagnostic"].as_str() {
                writeln!(w, "  {d}")?;
            }
            for observed in evidence["caller_uses"].as_array().into_iter().flatten() {
                writeln!(
                    w,
                    "  caller {:#x}: call {:#x}, {}-bit use of {} at {:#x}",
                    observed["caller"].as_u64().unwrap_or_default(),
                    observed["call_instruction"].as_u64().unwrap_or_default(),
                    observed["observed_bits"],
                    observed["register"].as_str().unwrap_or("x0"),
                    observed["use_instruction"].as_u64().unwrap_or_default()
                )?;
            }
        }
        if cmd == "cfg" {
            for l in v["graph"]["loops"].as_array().into_iter().flatten() {
                writeln!(
                    w,
                    "loop header={} latch={}",
                    cell("address", &l["header"]),
                    cell("address", &l["latch"])
                )?;
            }
        }
    } else if let Some(rows) = v.as_array() {
        for v in rows {
            row(w, v)?
        }
    } else if cmd == "info" {
        if let Some(m) = v["header"].as_object() {
            for (k, v) in m {
                writeln!(w, "{k:12} {}", cell(k, v))?
            }
        }
    } else {
        serde_json::to_writer_pretty(&mut *w, &v)?;
        writeln!(w)?;
    }
    if matches!(cmd, "decompile" | "disasm" | "cfg" | "info") {
        for d in v[if cmd == "info" {
            "warnings"
        } else {
            "diagnostics"
        }]
        .as_array()
        .into_iter()
        .flatten()
        {
            writeln!(w, "/* {} */", cell("", d))?
        }
    }
    Ok(())
}
