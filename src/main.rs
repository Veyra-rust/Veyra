use veyra::{
    Result,
    cli::{self, Options},
    engine::Engine,
};
fn run() -> Result<()> {
    let (args, o) = cli::parse(std::env::args().skip(1), Options::default())
        .map_err(|e| format!("usage: {e}"))?;
    let cmd = args.first().map_or("help", String::as_str);
    if cmd == "help" {
        println!("{}", cli::HELP);
        return Ok(());
    }
    if cmd == "version" {
        println!("rea {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    ctrlc::set_handler(|| {
        veyra::analysis::CANCEL.store(true, std::sync::atomic::Ordering::Relaxed)
    })?;
    if matches!(cmd, "open" | "shell") {
        if args.len() > 2 {
            return Err("usage: rea open [file]".into());
        }
        return veyra::shell::run(args.get(1).map(String::as_str), o);
    }
    if !cli::COMMANDS.contains(&cmd) || args.len() != 2 {
        return Err("usage: rea <command> <file> [options] (see rea help)".into());
    }
    let mut e = Engine::open(args[1].as_ref(), &o.load, o.db.as_deref())?;
    let v = cli::query(&mut e, cmd, &o, None)?;
    cli::print(&mut std::io::stdout().lock(), cmd, v, &o)?;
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
        eprintln!("rea: {e}");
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
