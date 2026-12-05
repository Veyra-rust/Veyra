use crate::{
    Result,
    cli::{self, Options},
    engine::Engine,
};
use rustyline::{
    Context, Editor, Helper,
    completion::{Completer, Pair},
    error::ReadlineError,
    highlight::Highlighter,
    hint::Hinter,
    history::DefaultHistory,
    validate::Validator,
};
use std::{
    borrow::Cow,
    io::{self, BufRead, IsTerminal, Write},
    path::{Path, PathBuf},
    sync::atomic::Ordering,
};
#[derive(Default)]
struct Help {
    symbols: Vec<String>,
    plugins: Vec<String>,
}
impl Helper for Help {}
impl Hinter for Help {
    type Hint = String;
}
impl Validator for Help {}
impl Completer for Help {
    type Candidate = Pair;
    fn complete(
        &self,
        line: &str,
        pos: usize,
        _: &Context<'_>,
    ) -> rustyline::Result<(usize, Vec<Pair>)> {
        let start = line[..pos].rfind(char::is_whitespace).map_or(0, |n| n + 1);
        let prefix = &line[start..pos];
        let mk = |s: &str| Pair {
            display: s.to_owned(),
            replacement: s.to_owned(),
        };
        let result = if start == 0 {
            cli::COMMANDS
                .iter()
                .copied()
                .chain(self.plugins.iter().map(String::as_str))
                .filter(|s| s.starts_with(prefix))
                .map(mk)
                .collect()
        } else {
            self.symbols
                .iter()
                .filter(|s| s.starts_with(prefix))
                .take(100)
                .map(|s| mk(s))
                .collect()
        };
        Ok((start, result))
    }
}
impl Highlighter for Help {
    fn highlight_char(&self, _: &str, _: usize, _: rustyline::highlight::CmdKind) -> bool {
        std::env::var_os("NO_COLOR").is_none()
    }
    fn highlight<'l>(&self, line: &'l str, _: usize) -> Cow<'l, str> {
        let cmd = line.split_whitespace().next().unwrap_or("");
        if (cli::COMMANDS.contains(&cmd) || self.plugins.iter().any(|p| p == cmd))
            && std::env::var_os("NO_COLOR").is_none()
        {
            Cow::Owned(line.replacen(cmd, &format!("\x1b[36m{cmd}\x1b[0m"), 1))
        } else {
            Cow::Borrowed(line)
        }
    }
}
fn state_dir() -> Result<PathBuf> {
    let path = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| {
            if cfg!(windows) {
                std::env::var_os("LOCALAPPDATA").map(PathBuf::from)
            } else {
                None
            }
        })
        .or_else(|| std::env::var_os("HOME").map(|p| PathBuf::from(p).join(".local/state")))
        .ok_or("set XDG_STATE_HOME or HOME")?
        .join("veyra");
    std::fs::create_dir_all(&path)?;
    Ok(path)
}
pub fn run(initial: Option<&str>, mut defaults: Options) -> Result<()> {
    let tty = io::stdin().is_terminal();
    let state = state_dir()?;
    if defaults.db.is_none() {
        defaults.db = Some(state.join("analysis.sqlite"))
    }
    let mut engine = None;
    let mut current_path = initial.map(str::to_owned);
    let mut seek = None;
    let mut ed = Editor::<Help, DefaultHistory>::new()?;
    ed.set_helper(Some(Help::default()));
    let history = state.join("history");
    if tty && history.exists() {
        ed.load_history(&history)?
    }
    fn configure(o: &mut Options, key: &str, value: &str) -> Result<()> {
        let option = match key {
            "format" => "--format",
            "workers" => "--workers",
            "budget" => "--max-instructions",
            _ => return Err("set requires format, workers or budget".into()),
        };
        *o = cli::parse([option.to_string(), value.to_string()], o.clone())?.1;
        Ok(())
    }
    fn saved_options(e: &Engine, o: &mut Options) -> Result<()> {
        if let Some(p) = &e.project {
            for key in ["workers", "format", "budget"] {
                if let Some(v) = p.setting(key)? {
                    configure(o, key, &v)?
                }
            }
        }
        Ok(())
    }
    fn open(path: &str, o: &Options) -> Result<(Engine, Option<u64>)> {
        let e = Engine::with_input_mode(
            Path::new(path),
            &o.load,
            o.db.as_deref(),
            o.components()?,
            o.input_mode,
        )?;
        let seek = e
            .project
            .as_ref()
            .map(|p| p.setting("seek"))
            .transpose()?
            .flatten()
            .and_then(|s| s.parse().ok())
            .or(e.image.header.entry);
        Ok((e, seek))
    }
    let update = |ed: &mut Editor<Help, DefaultHistory>, e: &Engine| {
        let h = ed.helper_mut().unwrap();
        h.plugins = e.components.metadata.keys().cloned().collect();
        h.symbols = e
            .image
            .symbols
            .iter()
            .map(|s| s.name.clone())
            .chain(e.names.values().cloned())
            .collect();
        h.symbols.sort();
        h.symbols.dedup();
    };
    if let Some(path) = initial {
        let (e, a) = open(path, &defaults)?;
        saved_options(&e, &mut defaults)?;
        update(&mut ed, &e);
        engine = Some(e);
        seek = a
    }
    let stdin = io::stdin();
    let mut input = io::BufReader::new(&stdin);
    let mut w = io::stdout().lock();
    loop {
        let line = if tty {
            match ed.readline(&format!(
                "vra{}> ",
                seek.map_or_else(String::new, |a| format!("@{a:x}"))
            )) {
                Ok(s) => s,
                Err(ReadlineError::Interrupted) => continue,
                Err(ReadlineError::Eof) => break,
                Err(e) => return Err(e.into()),
            }
        } else {
            let mut s = String::new();
            if input.read_line(&mut s)? == 0 {
                break;
            }
            s
        };
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        crate::analysis::CANCEL.store(false, Ordering::Relaxed);
        ed.add_history_entry(line)?;
        let result = (|| -> Result<bool> {
            let tokens = shell_words::split(line)?;
            let mut base = defaults.clone();
            let selects = tokens
                .iter()
                .take_while(|t| t.as_str() != "--")
                .any(|t| matches!(t.as_str(), "--arch" | "--slice"));
            if selects || (!base.load.raw && tokens.first().is_some_and(|t| t == "open")) {
                base.load.arch = None;
                base.load.slice = None;
            }
            let (words, o) = cli::parse(tokens, base)?;
            let (cmd, args) = words.split_first().ok_or("missing command")?;
            o.validate_range(cmd)?;
            if cmd != "open" && o.plugins != defaults.plugins {
                return Err("specify --plugin when opening the image".into());
            }
            match cmd.as_str() {
                "quit" | "exit" => return Ok(false),
                "help" => cli::write_help(
                    &mut w,
                    ed.helper().unwrap().plugins.iter().map(String::as_str),
                )?,
                "history" => {
                    for (n, cmd) in ed.history().iter().enumerate() {
                        writeln!(w, "{}  {}", n + 1, cmd)?
                    }
                }
                "open" => {
                    if args.len() != 1 {
                        return Err("open requires one path".into());
                    }
                    let (e, a) = open(&args[0], &o)?;
                    defaults.load = o.load.clone();
                    defaults.db = o.db.clone();
                    defaults.plugins = o.plugins.clone();
                    defaults.input_mode = o.input_mode;
                    current_path = Some(args[0].clone());
                    saved_options(&e, &mut defaults)?;
                    update(&mut ed, &e);
                    engine = Some(e);
                    seek = a
                }
                _ => {
                    if selects {
                        let path = current_path.as_deref().ok_or("open a binary first")?;
                        let (e, a) = open(path, &o)?;
                        saved_options(&e, &mut defaults)?;
                        defaults.load = o.load.clone();
                        update(&mut ed, &e);
                        seek = a;
                        engine = Some(e);
                    }
                    let e = engine.as_mut().ok_or("open a binary first")?;
                    match cmd.as_str() {
                        "seek" => {
                            if args.len() != 1 {
                                return Err("seek requires an address or symbol".into());
                            }
                            seek = Some(e.resolve(&args[0])?);
                            writeln!(w, "{:#x}", seek.unwrap())?
                        }
                        "rename" | "comment" => {
                            let (a, value) = if args.len() > 1 {
                                if let Ok(a) = e.resolve(&args[0]) {
                                    (a, args[1..].join(" "))
                                } else {
                                    (cli::address(e, &o, seek)?, args.join(" "))
                                }
                            } else {
                                (cli::address(e, &o, seek)?, args.join(" "))
                            };
                            e.annotate(
                                a,
                                if cmd == "rename" { "name" } else { "comment" },
                                &value,
                            )?;
                            update(&mut ed, e)
                        }
                        "set" => {
                            if args.len() != 2 {
                                return Err("set requires a key and a value".into());
                            }
                            configure(&mut defaults, &args[0], &args[1])?;
                            if let Some(p) = &e.project {
                                p.set(&args[0], &args[1])?
                            }
                        }
                        "save" => {
                            if let (Some(a), Some(p)) = (seek, &e.project) {
                                p.set("seek", &a.to_string())?
                            }
                            writeln!(w, "saved")?
                        }
                        _ => {
                            let mut o = o;
                            if args.len() == 1
                                && matches!(
                                    cmd.as_str(),
                                    "cfg" | "disasm" | "ir" | "decompile" | "xrefs" | "signature"
                                )
                            {
                                o.at = Some(args[0].clone())
                            } else if !args.is_empty() {
                                return Err("unexpected positional argument".into());
                            }
                            cli::write_query(&mut w, e, cmd, &o, seek)?
                        }
                    }
                }
            }
            w.flush()?;
            Ok(true)
        })();
        match result {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) if tty => eprintln!("vra: {e}"),
            Err(e) => return Err(e),
        }
    }
    if tty {
        ed.append_history(&history)?
    }
    Ok(())
}
