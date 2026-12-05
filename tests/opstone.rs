//! Verify the Opstone path independently of the optional native decoder.
use veyra::decode::{Arg, Flow, builtin};

#[test]
fn branch_addresses_use_the_requested_pc_and_only_direct_targets() {
    let base = 0xffff_8000_0000_1010;
    for big in [false, true] {
        let mut decoder = builtin("arm64e", big).unwrap();
        for (word, mnemonic, flow, target) in [
            (0x17ff_ffffu32, "b", Flow::Jump, Some(base - 4)),
            (0x54ff_ffe0, "b.eq", Flow::Conditional, Some(base - 4)),
            (0x9400_0002, "bl", Flow::Call, Some(base + 8)),
            (0xd63f_0020, "blr", Flow::Call, None),
            (0xd61f_0020, "br", Flow::Jump, None),
            (0xd65f_0fff, "retab", Flow::Return, None),
            (0xd420_0000, "brk", Flow::Stop, None),
        ] {
            let bytes = if big {
                word.to_be_bytes()
            } else {
                word.to_le_bytes()
            };
            let ins = decoder.decode(&bytes, base).unwrap();
            assert_eq!(
                (ins.mnemonic.as_str(), &ins.flow, ins.target),
                (mnemonic, &flow, target)
            );
            assert_eq!(ins.end(), base + 4);
            assert!(decoder.decode(&bytes[..3], base).is_none());
            assert!(decoder.decode(&bytes, u64::MAX - 3).is_none());
        }
    }
}

#[test]
fn selects_opstones_apple_encoding_option_for_arm64e() {
    let word = 0x0020_101fu32;
    for big in [false, true] {
        let bytes = if big {
            word.to_be_bytes()
        } else {
            word.to_le_bytes()
        };
        assert!(builtin("arm64", big).unwrap().decode(&bytes, 0).is_none());
        let apple = builtin("arm64e", big).unwrap().decode(&bytes, 0).unwrap();
        assert_eq!(
            (apple.mnemonic.as_str(), apple.arguments.as_str()),
            ("ldx", "xzr")
        );
    }
}

#[test]
fn exposes_alias_operands_and_separates_memory_writeback_from_tied_registers() {
    let mut decoder = builtin("arm64", false).unwrap();
    let mut decode = |word: u32| decoder.decode(&word.to_le_bytes(), 0x1000).unwrap();
    let cmp = decode(0xeb02_003f);
    assert_eq!(cmp.mnemonic, "cmp");
    assert!(cmp.writes_flags);
    assert_eq!(cmp.operands.len(), 2);
    assert!(
        cmp.operands
            .iter()
            .all(|op| op.access == 1 && op.width == 64)
    );
    let movk = decode(0xf2a0_8000);
    assert_eq!(movk.writeback, 0);
    assert!(movk.operands[1].modified);
    let post = decode(0xf840_8420); // ldr x0, [x1], #8
    assert_eq!(post.writeback, 2);
    assert!(
        matches!(&post.operands[1].arg, Arg::Mem { base, displacement: 0, .. } if base == "x1")
    );
    assert_eq!(post.operands[2].arg, Arg::Imm { value: 8 });
    let literal = decode(0x9800_0040);
    assert_eq!(literal.operands[1].arg, Arg::Imm { value: 0x1008 });
}

#[test]
fn cli_lifts_an_aarch64_function() {
    use serde_json::Value;
    use std::{fs, process::Command};
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("constant.bin");
    // mov w0, #4; add w0, w0, #3; ret
    fs::write(
        &file,
        [0x80, 0, 0x80, 0x52, 0, 0x0c, 0, 0x11, 0xc0, 3, 0x5f, 0xd6],
    )
    .unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_vra"))
        .args(["decompile", "--raw", "--arch", "arm64", "--json"])
        .arg(file)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let pseudo: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert!(
        pseudo["lines"]
            .as_array()
            .unwrap()
            .iter()
            .any(|line| line["text"].as_str().unwrap().contains("return 7;"))
    );
}

#[test]
fn arm32_register_operands_keep_their_scalar_and_vector_widths() {
    let mut decoder = builtin("arm32", false).unwrap();
    for (word, names, width) in [
        (0xee30_0a81_u32, ["s0", "s1", "s2"], 32), // vadd.f32
        (0xee31_0b02, ["d0", "d1", "d2"], 64),     // vadd.f64
        (0xf222_0844, ["q0", "q1", "q2"], 128),    // vadd.i32
    ] {
        let i = decoder.decode(&word.to_le_bytes(), 0x1000).unwrap();
        assert_eq!(i.operands.len(), names.len());
        for (o, name) in i.operands.iter().zip(names) {
            assert_eq!(o.arg, Arg::Reg { name: name.into() });
            assert_eq!(o.width, width);
        }
    }
}

#[test]
fn explicit_arm_address_writeback_stays_visible_to_the_lifter() {
    let mut decoder = veyra::decode::builtin("arm32", false).unwrap();
    // str r0, [r1, #4]! and ldm r0!, {r2,r3} both modify an explicit base.
    for word in [0xe5a1_0004_u32, 0xe8b0_000c] {
        assert!(
            decoder
                .decode(&word.to_le_bytes(), 0x1000)
                .unwrap()
                .modified
        );
    }
}
