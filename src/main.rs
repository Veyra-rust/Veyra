use veyra::{
    Result,
    cli::{self, Options},
    engine::Engine,
};
fn run() -> Result<()> {
    let (args, o) = cli::parse(std::env::args().skip(1), Options::default())
        .map_err(|e| format!("usage: {e}"))?;
    let (cmd, positionals) = match args.as_slice() {
        [file]
            if o.has_range()
                && !cli::COMMANDS.contains(&file.as_str())
                && !matches!(file.as_str(), "shell" | "version") =>
        {
            ("disasm", args.as_slice())
        }
        [cmd, rest @ ..] => (cmd.as_str(), rest),
        [] if o.has_range() => {
            return Err("usage: address-range disassembly requires a file".into());
        }
        [] => ("help", args.as_slice()),
    };
    if cmd == "help" {
        return cli::write_help(
            &mut std::io::stdout().lock(),
            o.components()?.metadata.keys().map(String::as_str),
        );
    }
    if cmd == "version" {
        println!("vra {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    o.validate_range(cmd)?;
    ctrlc::set_handler(|| {
        veyra::analysis::CANCEL.store(true, std::sync::atomic::Ordering::Relaxed)
    })?;
    if matches!(cmd, "open" | "shell") {
        if positionals.len() > 1 {
            return Err("usage: vra open [file]".into());
        }
        return veyra::shell::run(positionals.first().map(String::as_str), o);
    }
    let components = o.components()?;
    if (!cli::COMMANDS.contains(&cmd) && !components.metadata.contains_key(cmd))
        || positionals.len() != 1
    {
        return Err("usage: vra <command> <file> [options] (see vra help)".into());
    }
    if cmd == "slices"
        && !o.load.raw
        && let Some(rows) =
            veyra::image::universal_slices(positionals[0].as_ref(), &o.load, o.input_mode)?
    {
        return cli::print(
            &mut std::io::stdout().lock(),
            cmd,
            serde_json::to_value(rows)?,
            &o,
        );
    }
    let mut e = Engine::with_input_mode(
        positionals[0].as_ref(),
        &o.load,
        o.db.as_deref(),
        components,
        o.input_mode,
    )?;
    cli::write_query(&mut std::io::stdout().lock(), &mut e, cmd, &o, None)?;
    if o.stats {
        eprintln!("cache hits={} misses={}", e.hits, e.misses)
    }
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        if e.downcast_ref::<std::io::Error>()
            .is_some_and(|e| e.kind() == std::io::ErrorKind::BrokenPipe)
            || e.downcast_ref::<serde_json::Error>()
                .and_then(|e| e.io_error_kind())
                == Some(std::io::ErrorKind::BrokenPipe)
        {
            return;
        }
        eprintln!("vra: {e}");
        std::process::exit(
            if veyra::analysis::CANCEL.load(std::sync::atomic::Ordering::Relaxed) {
                130
            } else if e.to_string().starts_with("usage:") {
                2
            } else {
                1
            },
        )
    }
}
