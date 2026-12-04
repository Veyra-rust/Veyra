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
    decode::{Capstone, Decoder, Flow},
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
            arch: Some(arch.into()),
            raw: true,
            base: 0x1000,
        },
    )
    .unwrap();
    (dir, image)
}
fn cli(path: &Path, cmd: &str, extra: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_rea"))
        .arg(cmd)
        .arg(path)
        .args(["--raw", "--arch", "x86-64", "--base", "0x1000", "--json"])
        .args(extra)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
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
        let mut d = Capstone::new(arch, false).unwrap();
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
fn persistent_project_isolates_content_and_annotations() {
    let (dir, _) = raw(&[0xb8, 7, 0, 0, 0, 0xc3], "x86-64");
    let path = dir.path().join("sample.bin");
    let db = dir.path().join("project.sqlite");
    let mut shell = Command::new(env!("CARGO_BIN_EXE_rea"))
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
        let o = Command::new(env!("CARGO_BIN_EXE_rea"))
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
    let mut decoder = Capstone::new("arm32", false).unwrap();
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
