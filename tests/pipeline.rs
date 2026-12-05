use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};
use tempfile::TempDir;
use veyra::{
    analysis,
    decode::{Flow, builtin},
    image::{Image, LoadOptions},
    ir::{self, Expr, Term},
    project::{Project, ProjectStore},
};

fn raw(bytes: &[u8], arch: &str) -> (TempDir, Image) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("sample.bin");
    fs::write(&path, bytes).unwrap();
    let image = Image::open(
        &path,
        &LoadOptions {
            slice: None,
            arch: Some(arch.into()),
            raw: true,
            base: 0x1000,
        },
    )
    .unwrap();
    (dir, image)
}
fn raw_cli() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_vra"));
    cmd.args(["--raw", "--arch", "x86-64", "--base", "0x1000", "--json"]);
    cmd
}
fn cli(path: &Path, cmd: &str, extra: &[&str]) -> Value {
    let output = raw_cli().arg(cmd).arg(path).args(extra).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}
#[test]
fn address_range_shorthand_and_explicit_command_agree() {
    // ret followed by a 3-byte add and another ret, all within the same mapping.
    let (dir, _) = raw(&[0xc3, 0x83, 0xc0, 3, 0xc3], "x86-64");
    let path = dir.path().join("sample.bin");
    let run = raw_cli()
        .args(["--start-address", "0x1000", "--stop-address=4100"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(run.stderr.is_empty());
    let scan: Value = serde_json::from_slice(&run.stdout).unwrap();
    assert_eq!(
        scan,
        cli(
            &path,
            "disasm",
            &["--start-address=4096", "--stop-address", "0x1004"]
        )
    );
    assert_eq!(scan["mode"], "linear");
    assert_eq!(scan["start_address"], 4096);
    assert_eq!(scan["stop_address"], 4100);
    assert_eq!(scan["next_address"], 4100);
    assert_eq!(scan["stop_reason"], "stop_address");
    let rows = scan["instructions"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["mnemonic"], "ret");
    assert_eq!(rows[1]["mnemonic"], "add");
    assert_eq!(
        cli(&path, "disasm", &[])["instructions"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}
#[test]
fn address_range_reports_incomplete_scans() {
    let (dir, _) = raw(&[0x90, 0x83, 0xc0, 3, 0xc3], "x86-64");
    let path = dir.path().join("sample.bin");
    for (options, reason, next, count) in [
        (vec!["--stop-address", "0x1003"], "undecodable", 0x1001, 1),
        (
            vec!["--at", "0x1001", "--stop-address", "0x1003"],
            "undecodable",
            0x1001,
            0,
        ),
        (vec!["--start-address", "0x1001"], "section_end", 0x1005, 2),
        (
            vec!["--stop-address", "0xffffffffffffffff"],
            "section_end",
            0x1005,
            3,
        ),
        (
            vec!["--stop-address", "0x1005", "--limit", "2"],
            "instruction_limit",
            0x1004,
            2,
        ),
        (
            vec!["--stop-address", "0x1005", "--max-instructions", "1"],
            "instruction_limit",
            0x1001,
            1,
        ),
    ] {
        let v = cli(&path, "disasm", &options);
        assert_eq!(v["stop_reason"], reason);
        assert_eq!(v["next_address"], next);
        assert_eq!(v["instructions"].as_array().unwrap().len(), count);
    }
}
#[test]
fn invalid_address_range_cli_errors() {
    let (dir, _) = raw(&[0x90, 0xc3], "x86-64");
    let path = dir.path().join("sample.bin");
    for (cmd, args, code, diagnostic) in [
        (
            "disasm",
            vec!["--start-address", "0x1001", "--stop-address", "0x1000"],
            2,
            "greater",
        ),
        ("disasm", vec!["--stop-address", "0x1000"], 2, "greater"),
        (
            "disasm",
            vec!["--start-address", "0x1002"],
            1,
            "outside executable",
        ),
        (
            "disasm",
            vec!["--start-address", "0x1000", "--at", "0x1001"],
            2,
            "choose one start",
        ),
        ("info", vec!["--stop-address=9"], 2, "only to disasm"),
        ("disasm", vec!["--stop-address"], 2, "requires an address"),
        (
            "disasm",
            vec!["--start-address=0x10000000000000000"],
            2,
            "invalid address",
        ),
        (
            "disasm",
            vec!["--start-address", "1", "--start-address=2"],
            2,
            "specified twice",
        ),
    ] {
        let run = raw_cli().arg(cmd).arg(&path).args(&args).output().unwrap();
        assert_eq!(run.status.code(), Some(code), "{args:?}");
        assert!(run.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&run.stderr).contains(diagnostic),
            "{args:?}"
        );
    }
}
#[test]
fn shell_range_uses_seek_for_an_omitted_start() {
    let (dir, _) = raw(&[0xc3, 0x90, 0xc3], "x86-64");
    let mut child = raw_cli()
        .arg("open")
        .arg(dir.path().join("sample.bin"))
        .env("XDG_STATE_HOME", dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"seek 0x1001\ndisasm --stop-address 0x1002\nquit\n")
        .unwrap();
    let run = child.wait_with_output().unwrap();
    assert!(run.status.success());
    let output = std::str::from_utf8(&run.stdout).unwrap();
    let scan: Value = serde_json::from_str(output.lines().nth(1).unwrap()).unwrap();
    assert_eq!(scan["instructions"].as_array().unwrap().len(), 1);
    assert_eq!(scan["instructions"][0]["address"], 0x1001);
    assert_eq!(scan["next_address"], 0x1002);
}
#[test]
fn supported_decoders() {
    for (arch, bytes, mnemonic, flow) in [
        ("x86", &[0xc3][..], "ret", Flow::Return),
        ("x86-64", &[0xeb, 0xfe], "jmp", Flow::Jump),
        ("arm64", &[0xc0, 3, 0x5f, 0xd6], "ret", Flow::Return),
        ("arm64e", &[0xff, 0x0b, 0x5f, 0xd6], "retaa", Flow::Return),
        ("arm32", &[0x1e, 0xff, 0x2f, 0xe1], "bx", Flow::Return),
        ("thumb", &[0x70, 0x47], "bx", Flow::Return),
    ] {
        let mut d = builtin(arch, false).unwrap();
        let i = d.decode(bytes, 0x1000).unwrap();
        assert_eq!(i.mnemonic, mnemonic);
        assert_eq!(i.flow, flow);
        assert!(d.decode(&[], 0).is_none());
    }
}
#[test]
fn branches_split_existing_blocks_and_find_loop() {
    // mov eax,0; add eax,1; cmp eax,3; jne add; ret
    let (_, image) = raw(
        &[
            0xb8, 0, 0, 0, 0, 0x83, 0xc0, 1, 0x83, 0xf8, 3, 0x75, 0xf8, 0xc3,
        ],
        "x86-64",
    );
    let f = analysis::analyze(&image, 0x1000, 128).unwrap();
    assert_eq!(
        f.blocks.iter().map(|b| b.address).collect::<Vec<_>>(),
        [0x1000, 0x1005, 0x100d]
    );
    assert_eq!(f.graph.dominators[&0x1005], Some(0x1000));
    assert_eq!(f.graph.post_dominators[&0x1005], Some(0x100d));
    assert_eq!(f.graph.loops[0].members, [0x1005]);
    let p = ir::lift(&f, "Raw", &ir::ScalarLifter).unwrap();
    assert!(
        p.blocks[1]
            .nodes
            .iter()
            .any(|n| n.kind == "phi" && n.incoming.len() == 2)
    );
}
#[test]
fn indirect_and_truncated_preserve_uncertainty() {
    let (_, image) = raw(&[0xff, 0xe0, 0x90], "x86-64");
    let f = analysis::analyze(&image, 0x1000, 10).unwrap();
    assert_eq!(f.blocks[0].edges[0].target, None);
    assert_eq!(f.blocks[0].instructions.len(), 1);
    let (_, image) = raw(&[0x90, 0x0f], "x86-64");
    let f = analysis::analyze(&image, 0x1000, 10).unwrap();
    assert!(f.diagnostics[0].contains("undecodable"));
}
#[test]
fn instruction_limit_and_boundary() {
    let (_, image) = raw(&[0x90, 0x90, 0x90, 0xc3], "x86-64");
    let f = analysis::analyze(&image, 0x1000, 2).unwrap();
    assert_eq!(f.blocks[0].instructions.len(), 2);
    assert!(!f.blocks[0].edges[0].local);
    assert!(f.diagnostics[0].contains("limit"));
    assert!(analysis::analyze(&image, 0x1004, 32).is_err());
}
#[test]
fn folding_is_width_correct_and_traceable() {
    // eax is a wrapping 32-bit value zero extended to rax.
    let (dir, _) = raw(
        &[0xb8, 0xff, 0xff, 0xff, 0xff, 0x83, 0xc0, 2, 0xc3],
        "x86-64",
    );
    let path = dir.path().join("sample.bin");
    let v = cli(&path, "decompile", &[]);
    let line = v["lines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["text"].as_str().unwrap().contains("return "))
        .unwrap();
    assert!(line["text"].as_str().unwrap().contains("return 1;"));
    assert_eq!(line["instructions"], json!([4096, 4101, 4104]));
    assert!(line["ir"].as_array().unwrap().len() >= 3);
    assert!(v["assembly_to_lines"]["4096"].as_array().unwrap().len() == 1)
}
#[test]
fn opaque_invalidates_constants() {
    let (_, image) = raw(&[0xb8, 1, 0, 0, 0, 0x0f, 0xa2, 0xc3], "x86-64");
    let f = analysis::analyze(&image, 0x1000, 20).unwrap();
    let mut p = ir::lift(&f, "Raw", &ir::ScalarLifter).unwrap();
    ir::optimize(&mut p);
    let opaque = p.blocks[0]
        .nodes
        .iter()
        .find(|n| n.kind == "opaque")
        .unwrap();
    assert!(opaque.text.as_ref().unwrap().contains("cpuid"));
    let ret = p.blocks[0].nodes.last().unwrap();
    let Term::Value(name) = &ret.expr.term else {
        panic!("stale constant")
    };
    assert!(opaque.outputs.contains(name));
}
#[test]
fn conditional_join_keeps_both_values() {
    // test edi,edi; je second; mov eax,1; jmp done; second: mov eax,2; done: ret
    let (dir, _) = raw(
        &[
            0x85, 0xff, 0x74, 7, 0xb8, 1, 0, 0, 0, 0xeb, 5, 0xb8, 2, 0, 0, 0, 0xc3,
        ],
        "x86-64",
    );
    let path = dir.path().join("sample.bin");
    let p = cli(&path, "ir", &[]);
    let phi = p["blocks"].as_array().unwrap().last().unwrap()["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["kind"] == "phi")
        .unwrap();
    assert_eq!(phi["expr"]["args"][0], "phi");
    assert_eq!(phi["expr"]["args"][1][0]["args"], 1);
    assert_eq!(phi["expr"]["args"][1][1]["args"], 2);
    let v = cli(&path, "decompile", &[]);
    assert!(
        v["lines"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["text"].as_str().unwrap().contains("else {"))
    );
}
#[test]
fn comparison_chain_becomes_switch() {
    let (dir, _) = raw(
        &[
            0x83, 0xff, 1, 0x74, 6, 0x83, 0xff, 2, 0x74, 2, 0xc3, 0xc3, 0xc3,
        ],
        "x86-64",
    );
    let v = cli(&dir.path().join("sample.bin"), "decompile", &[]);
    let t = v["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["text"].as_str().unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        t.contains("switch (") && t.contains("case 1:") && t.contains("case 2:"),
        "{t}"
    );
}
#[test]
fn frame_recovers_entry_relative_stack_slot() {
    // sub rsp, 16; mov [rsp+8], edi; mov eax,[rsp+8]; add rsp,16; ret
    let (dir, _) = raw(
        &[
            0x48, 0x83, 0xec, 16, 0x89, 0x7c, 0x24, 8, 0x8b, 0x44, 0x24, 8, 0x48, 0x83, 0xc4, 16,
            0xc3,
        ],
        "x86-64",
    );
    let p = cli(&dir.path().join("sample.bin"), "ir", &[]);
    assert_eq!(p["frame"]["observed_stack_depth"], 16);
    assert_eq!(
        p["frame"]["slots"][0],
        json!({"offset":-8,"bits":32,"reads":[4104],"writes":[4100]})
    );
}
#[test]
fn stack_parameter_candidates_exclude_return_slots_and_overlapping_writes() {
    // Read the return address, overwrite one byte of the first argument, then
    // read that argument and the untouched second one.
    let (dir, _) = raw(
        &[
            0x48, 0x8b, 0x04, 0x24, 0xc6, 0x44, 0x24, 9, 0, 0x8b, 0x44, 0x24, 8, 0x8b, 0x44, 0x24,
            16, 0xc3,
        ],
        "x86-64",
    );
    let result = cli(&dir.path().join("sample.bin"), "signature", &[]);
    assert_eq!(
        result["inferred"]["stack_parameter_candidates"],
        json!([
            {"entry_sp_offset": 16, "observed_bits": 32, "evidence": [0x100d]}
        ])
    );
}

#[test]
fn persistent_project_isolates_content_and_annotations() {
    let (dir, _) = raw(&[0xb8, 7, 0, 0, 0, 0xc3], "x86-64");
    let path = dir.path().join("sample.bin");
    let db = dir.path().join("project.sqlite");
    let mut shell = Command::new(env!("CARGO_BIN_EXE_vra"))
        .args([
            "open",
            path.to_str().unwrap(),
            "--raw",
            "--arch",
            "x86-64",
            "--base",
            "0x1000",
            "--project",
            db.to_str().unwrap(),
        ])
        .env("XDG_STATE_HOME", dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    shell
        .stdin
        .take()
        .unwrap()
        .write_all(b"seek 0x1000\nrename answer\ncomment 'known value'\nsave\nquit\n")
        .unwrap();
    assert!(shell.wait().unwrap().success());
    let extra = ["--project", db.to_str().unwrap(), "--function", "answer"];
    let a = cli(&path, "decompile", &extra);
    assert_eq!(cli(&path, "decompile", &extra), a);
    assert_eq!(
        cli(&path, "disasm", &extra)["instructions"][0]["comment"],
        "known value"
    );
    fs::write(&path, [0xc3]).unwrap();
    assert_eq!(cli(&path, "annotations", &extra)["names"], json!({}));
}
#[test]
fn decoder_upgrade_rebuilds_cached_index_and_keeps_annotations() {
    let (dir, _) = raw(&[0xb8, 1, 0, 0, 0, 0xc3], "x86-64");
    let path = dir.path().join("sample.bin");
    let db = dir.path().join("upgrade.sqlite");
    let options = LoadOptions {
        arch: Some("x86-64".into()),
        base: 0x1000,
        raw: true,
        slice: None,
    };
    let open = || veyra::engine::Engine::open(&path, &options, Some(&db)).unwrap();
    {
        let mut engine = open();
        engine.annotate(0x1000, "name", "answer").unwrap();
        engine.annotate(0x1000, "comment", "returns one").unwrap();
        // This is the persisted index from the old x86-64 Opstone-only build.
        let index = json!({
            "functions": [{"address":4096, "name":"sub_1000", "evidence":"raw base",
                "instructions":0, "complete":false, "diagnostics":["no decoder for x86-64"]}],
            "references":[], "by_target":{}, "by_symbol":{}
        });
        let store = engine.project.as_mut().unwrap();
        store
            .write(
                "index-6",
                "builtins-1/128/cfg-13-opstone",
                &serde_json::to_vec(&index).unwrap(),
            )
            .unwrap();
    }
    for warm in [false, true] {
        let mut engine = open();
        assert_eq!(engine.resolve("answer").unwrap(), 0x1000);
        assert_eq!(engine.comments[&0x1000], "returns one");
        let misses = engine.misses;
        let index = engine.index(128, 1).unwrap();
        let [function] = index.functions.as_slice() else {
            panic!("expected one function")
        };
        assert!(function.complete, "{:?}", function.diagnostics);
        assert_eq!(function.instructions, 2);
        assert_eq!(engine.misses == misses, warm);
    }
}

#[test]
fn project_and_public_digest_keep_sha256_identity_across_hash_chunks() {
    let (dir, image) = raw(&vec![b'a'; (4 << 20) + 1], "x86-64");
    let expected = "acd560a1e1d523c090ab93aed616d154b7b5e8206a153cced729d83f2c7dcfc3";
    assert_eq!(image.digest(), expected);
    let db_path = dir.path().join("hash.sqlite");
    let path = dir.path().join("sample.bin");
    cli(&path, "info", &["--project", db_path.to_str().unwrap()]);
    let db = rusqlite::Connection::open(&db_path).unwrap();
    let id: String = db
        .query_row("SELECT id FROM images", [], |row| row.get(0))
        .unwrap();
    assert_eq!(id.split('/').next(), Some(expected));
}

#[test]
fn sqlite_checks_schema_and_migrates() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("db");
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch("CREATE TABLE unrelated(v);").unwrap();
    drop(db);
    assert!(Project::open(&path, "id".into()).is_err());
    let path = dir.path().join("v1");
    let db = rusqlite::Connection::open(&path).unwrap();
    db.pragma_update(None, "application_id", 0x56455952)
        .unwrap();
    db.execute_batch("CREATE TABLE images(id TEXT PRIMARY KEY,metadata TEXT NOT NULL); CREATE TABLE annotations(image,address,kind,value,PRIMARY KEY(image,address,kind)); PRAGMA user_version=1;").unwrap();
    drop(db);
    let p = Project::open(&path, "id".into()).unwrap();
    p.set("seek", "8192").unwrap();
    assert_eq!(p.setting("seek").unwrap().as_deref(), Some("8192"));
}
#[test]
fn malformed_headers_fail_cleanly() {
    let d = TempDir::new().unwrap();
    let path = d.path().join("broken");
    for prefix in [
        b"\x7fELF".as_slice(),
        b"MZ",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
    ] {
        for n in [0, 1, 3, 8, 16, 32, 64, 128] {
            let mut data = prefix.to_vec();
            data.resize(n, 0xff);
            fs::write(&path, data).unwrap();
            assert!(Image::open(&path, &LoadOptions::default()).is_err());
        }
    }
}
#[test]
fn snapshot_bytes_survive_rewrite_and_truncation() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("changing.bin");
    fs::write(&path, [0x90, 0xc3]).unwrap();
    let load = LoadOptions {
        slice: None,
        raw: true,
        arch: Some("x86-64".into()),
        base: 0x1000,
    };
    let image = Image::open_with_mode(&path, &load, veyra::image::InputMode::Snapshot).unwrap();
    fs::write(&path, []).unwrap();
    assert_eq!(image.data(), [0x90, 0xc3]);
    assert_eq!(
        analysis::linear(&image, 0x1000, 2).unwrap()[1].mnemonic,
        "ret"
    );
}
#[test]
fn streamed_strings_preserve_filter_order_limits_and_json_escaping() {
    let (dir, _) = raw(
        b"skip!\0match \"one\"\0skip too\0match two\0match three",
        "x86-64",
    );
    let path = dir.path().join("sample.bin");
    let args = ["--snapshot", "--filter", "match", "--limit", "2"];
    let v = cli(&path, "strings", &args);
    assert_eq!(
        v.as_array()
            .unwrap()
            .iter()
            .map(|r| r["string"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["match \"one\"", "match two"]
    );
    assert_eq!(cli(&path, "strings", &["--filter", "absent"]), json!([]));
}
#[test]
fn worker_count_changes_no_results() {
    // call leaf; ret; leaf: mov eax,11; ret
    let (d, _) = raw(&[0xe8, 1, 0, 0, 0, 0xc3, 0xb8, 11, 0, 0, 0, 0xc3], "x86-64");
    let path = d.path().join("sample.bin");
    for cmd in ["functions", "callgraph"] {
        let one = cli(&path, cmd, &["--workers", "1"]);
        assert_eq!(one, cli(&path, cmd, &["--workers", "4"]));
    }
    let rows = cli(&path, "xrefs", &["--at", "0x1006"]);
    assert_eq!(rows[0]["from"], 4096);
    assert_eq!(rows[0]["kind"], "call");
}
#[test]
fn signed_and_width_sensitive_return_expression() {
    let (_, image) = raw(&[0x8d, 0x47, 3, 0xc3], "x86-64");
    let f = analysis::analyze(&image, 0x1000, 16).unwrap();
    let p = ir::lift(&f, "Elf", &ir::ScalarLifter).unwrap();
    let def = &p.blocks[0].nodes[0];
    assert_eq!(def.expr.bits, 64);
    let mut widths = vec![];
    def.expr.walk(&mut |e: &Expr| widths.push(e.bits));
    assert!(widths.contains(&32));
    assert_eq!(p.arguments, ["rdi"]);
}

#[test]
fn cache_identity_and_concurrent_opens() {
    let (dir, _) = raw(&[0xb8, 4, 0, 0, 0, 0xc3], "x86-64");
    let path = dir.path().join("sample.bin");
    let db = dir.path().join("concurrent.sqlite");
    std::thread::scope(|scope| {
        let jobs = (0..4)
            .map(|_| scope.spawn(|| cli(&path, "decompile", &["--project", db.to_str().unwrap()])))
            .collect::<Vec<_>>();
        let outputs = jobs
            .into_iter()
            .map(|j| j.join().unwrap())
            .collect::<Vec<_>>();
        assert!(outputs.windows(2).all(|p| p[0] == p[1]));
    });
    let db = rusqlite::Connection::open(db).unwrap();
    let check: String = db
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(check, "ok");
}
#[test]
fn custom_backend_and_metadata_are_dispatched() {
    use veyra::{Result, components::Components, engine::Engine, metadata::MetadataParser};
    struct TestParser;
    impl MetadataParser for TestParser {
        fn inspect(&self, img: &Image) -> Result<Value> {
            Ok(json!({"loaded":img.header.arch}))
        }
    }
    let (dir, _) = raw(&[0xc3], "x86-64");
    let path = dir.path().join("sample.bin");
    let mut c = Components {
        revision: "test-backend".into(),
        ..Default::default()
    };
    c.metadata.insert("custom".into(), Box::new(TestParser));
    c.decoders.insert(
        "x86-64".into(),
        |_, _| Err("custom decoder selected".into()),
    );
    let mut e = Engine::with_components(
        &path,
        &LoadOptions {
            slice: None,
            arch: Some("x86-64".into()),
            raw: true,
            base: 0,
        },
        None,
        c,
    )
    .unwrap();
    assert_eq!(
        veyra::cli::query(&mut e, "custom", &Default::default(), None).unwrap(),
        json!({"loaded":"x86-64"})
    );
    assert!(
        e.function(0, 10)
            .unwrap_err()
            .to_string()
            .contains("custom decoder")
    );
}
#[test]
fn map_round_trip_and_limits() {
    let (d, _) = raw(&[0x90, 0xc3], "x86-64");
    let path = d.path().join("sample.bin");
    let a = cli(&path, "map", &["--at", "0x1001"]);
    assert_eq!(a[0]["file_offset"], 1);
    assert_eq!(a, cli(&path, "map", &["--file-offset", "1"]));
    for args in [
        ["--max-instructions", "0"],
        ["--workers", "0"],
        ["--limit", "-2"],
    ] {
        let o = Command::new(env!("CARGO_BIN_EXE_vra"))
            .arg("info")
            .arg(&path)
            .args(args)
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(2));
    }
}

#[test]
fn pc_writes_do_not_treat_arithmetic_displacements_as_destinations() {
    // add pc, r0, #4
    let mut decoder = builtin("arm32", false).unwrap();
    let i = decoder.decode(&[4, 0xf0, 0x80, 0xe2], 0x1000).unwrap();
    assert_eq!(i.flow, Flow::Jump);
    assert_eq!(i.target, None);
}
#[test]
fn loop_counter_effects_are_not_lost() {
    let (_, image) = raw(&[0xb9, 2, 0, 0, 0, 0xe2, 0xfe, 0x89, 0xc8, 0xc3], "x86-64");
    let f = analysis::analyze(&image, 0x1000, 30).unwrap();
    let p = ir::lift(&f, "Raw", &ir::ScalarLifter).unwrap();
    assert!(
        p.blocks
            .iter()
            .flat_map(|b| &b.nodes)
            .any(|n| n.kind == "opaque" && n.text.as_ref().is_some_and(|s| s.starts_with("loop")))
    );
}

#[test]
fn partial_register_writes_and_sign_extension() {
    for (bytes, expected) in [
        (
            vec![0xb8, 0x78, 0x56, 0x34, 0x12, 0xb4, 0xff, 0xb0, 0x11, 0xc3],
            0x1234ff11u64,
        ),
        (
            vec![0xb8, 0x78, 0x56, 0x34, 0x12, 0x66, 0xb8, 0x11, 0x22, 0xc3],
            0x12342211,
        ),
        (
            vec![0xb8, 0, 0x80, 0, 0, 0x0f, 0xbe, 0xc4, 0xc3],
            0xffffff80,
        ),
        (
            vec![0xb8, 0, 0, 0, 0x80, 0x48, 0x63, 0xc0, 0xc3],
            0xffffffff80000000,
        ),
    ] {
        let (dir, _) = raw(&bytes, "x86-64");
        let ir = cli(&dir.path().join("sample.bin"), "ir", &[]);
        let end = ir["blocks"][0]["nodes"].as_array().unwrap().last().unwrap();
        assert_eq!(end["kind"], "return");
        assert_eq!(end["expr"]["args"], expected, "{bytes:x?}");
    }
}

#[test]
fn x86_setcc_compares_at_operand_width() {
    for (left, right, cc, expected) in [
        (0x80000000u32, 1u32, 0x9c, 1), // signed less across overflow
        (0x80000000, 1, 0x92, 0),       // same operands, unsigned below
        (0x80000000, 1, 0x90, 1),       // signed subtraction overflow
        (7, 7, 0x94, 1),                // zero
        (0, 1, 0x9a, 1),                // low byte 0xff has even parity
        (3, 1, 0x9a, 0),
    ] {
        let mut bytes = vec![0x31, 0xc9, 0xb8]; // xor ecx,ecx; mov eax, imm
        bytes.extend(left.to_le_bytes());
        bytes.push(0x3d); // cmp eax, imm
        bytes.extend(right.to_le_bytes());
        bytes.extend([0x0f, cc, 0xc1, 0x0f, 0xb6, 0xc1, 0xc3]); // setcc cl; movzx eax,cl; ret
        let (dir, _) = raw(&bytes, "x86-64");
        let ir = cli(&dir.path().join("sample.bin"), "ir", &[]);
        let ret = ir["blocks"][0]["nodes"].as_array().unwrap().last().unwrap();
        assert_eq!(ret["expr"]["op"], "constant", "{bytes:x?}");
        assert_eq!(ret["expr"]["args"], expected);
    }
}

#[test]
fn irreducible_function_preserves_both_cycle_entries() {
    // The first test can enter either side of the two-counter loop.
    let (dir, _) = raw(
        &[
            0x85, 0xff, 0x74, 6, 0xff, 0xcf, 0x85, 0xff, 0x74, 4, 0xff, 0xce, 0x75, 0xf6, 0xc3,
        ],
        "x86-64",
    );
    let path = dir.path().join("sample.bin");
    let cfg = cli(&path, "cfg", &[]);
    assert_eq!(
        cfg["graph"]["irreducible_regions"],
        json!([{
            "members":[0x1004,0x100a], "entries":[0x1004,0x100a]
        }])
    );
    let output = cli(&path, "decompile", &[]);
    let lines: Vec<_> = output["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|line| line["text"].as_str().unwrap().trim())
        .collect();
    for label in ["L_1004:", "L_100a:"] {
        assert!(lines.contains(&label));
    }
    assert!(
        output["diagnostics"][0]
            .as_str()
            .unwrap()
            .contains("irreducible")
    );
}
