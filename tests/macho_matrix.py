"""Structural Mach-O regression fixtures. Only the optional local check uses CoreVideo."""
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

ARM64, X64 = 0x0100000C, 0x01000007


def run(*args, **kw):
    return subprocess.run(args, capture_output=True, check=True, **kw).stdout


def query(vra, cmd, path, *opts):
    return json.loads(run(vra, cmd, path, "--json", *opts))


def fat(path, records, wide=False, order=">"):
    data = bytearray(8 + len(records) * (32 if wide else 20))
    struct.pack_into(order + "II", data, 0, 0xcafebabf if wide else 0xcafebabe, len(records))
    offsets = []
    for i, (cpu, sub, raw) in enumerate(records):
        data.extend(bytes(-len(data) % 4096))
        off = len(data)
        offsets.append(off)
        if wide:
            struct.pack_into(order + "IIQQII", data, 8 + i * 32, cpu, sub, off, len(raw), 12, 0)
        else:
            struct.pack_into(order + "IIIII", data, 8 + i * 20, cpu, sub, off, len(raw), 12)
        data.extend(raw)
    path.write_bytes(data)
    return offsets


def compile_objects(cc, root):
    result = []
    for target, name, value, cpu in (("arm64", "alpha", 7, ARM64), ("x86_64", "beta", 13, X64),
                                      ("arm64e", "gamma", 23, ARM64), ("arm64", "delta", 31, ARM64)):
        obj = root / (name + ".o")
        run(cc, "-target", target + "-apple-macos12", "-O2", "-c", "-x", "c", "-", "-o", obj,
            input=f"int {name}(void) {{ return {value}; }}".encode())
        raw = obj.read_bytes()
        typ, sub = struct.unpack_from("<II", raw, 4)
        assert typ == cpu
        result.append((cpu, sub, raw))
    return result


def selection(vra, cc, root):
    records = compile_objects(cc, root)
    for wide in (False, True):
        for order in (">", "<"):
            path = root / f"fat-{int(wide)}-{'be' if order == '>' else 'le'}"
            offsets = fat(path, records, wide, order)
            rows = query(vra, "slices", path)
            for i, ((cpu, subtype, raw), off, row) in enumerate(zip(records, offsets, rows, strict=True)):
                assert (row["index"], row["cpu_type"], row["cpu_subtype"], row["offset"],
                        row["size"], row["align"]) == (i, cpu, subtype, off, len(raw), 12)
            assert query(vra, "info", path)["header"]["slice"] == rows[0]
            for i, (arch, sym) in enumerate(zip(("arm64", "x86-64", "arm64e", "arm64"),
                                                ("alpha", "beta", "gamma", "delta"))):
                opts = ["--slice", str(i)] if arch == "arm64" else ["--arch", arch]
                h = query(vra, "info", path, *opts)["header"]
                assert h["arch"] == arch and h["slice"] == rows[i]
                s, = query(vra, "symbols", path, "--filter", "_" + sym, *opts)
                address = s["address"]
                m, = query(vra, "map", path, "--at", str(address), *opts)
                assert m == query(vra, "map", path, "--file-offset", str(m["file_offset"]), *opts)[0]
                same, = query(vra, "map", root / (sym + ".o"), "--at", str(address))
                assert m["file_offset"] == offsets[i] + same["file_offset"]
                code = query(vra, "disasm", path, "--function", "_" + sym, *opts)["instructions"]
                assert code == query(vra, "disasm", root / (sym + ".o"), "--function", "_" + sym)["instructions"]
                assert path.read_bytes()[m["file_offset"]:m["file_offset"] + code[0]["size"]] == records[i][2][same["file_offset"]:same["file_offset"] + code[0]["size"]]
                assert query(vra, "functions", path, *opts)[0]["address"] == address
                assert query(vra, "exports", path, *opts) == query(vra, "exports", root / (sym + ".o"))
                assert query(vra, "decompile", path, "--at", str(address), *opts) == query(vra, "decompile", root / (sym + ".o"), "--at", str(address))
            for args, message in [(["--arch", "arm32"], b"available"), (["--slice", "7"], b"available"),
                                  (["--arch", "arm64"], b"ambiguous"), (["--slice", "1", "--arch", "arm64"], b"available")]:
                bad = subprocess.run([vra, "info", path, *args], capture_output=True)
                assert bad.returncode and message in bad.stderr.lower() and b"arm64e" in bad.stderr, bad
    # Directory listing and inspection of a healthy sibling survive a damaged first payload.
    path = root / "damaged"
    fat(path, [(ARM64, 0, b"broken"), records[1]])
    assert len(query(vra, "slices", path)) == 2
    assert query(vra, "info", path, "--slice", "1")["header"]["arch"] == "x86-64"
    err = subprocess.run([vra, "info", path], capture_output=True)
    assert err.returncode == 1 and b"slice 0" in err.stderr and b"0x1000" in err.stderr
    # FAT64 must preserve high bits even when the recorded payload is unavailable.
    wide_file = root / "high-offset"
    fat(wide_file, records[:2], True)
    directory = bytearray(wide_file.read_bytes())
    struct.pack_into(">Q", directory, 16, (1 << 32) + 4096)
    wide_file.write_bytes(directory)
    assert query(vra, "slices", wide_file)[0]["offset"] == (1 << 32) + 4096
    assert query(vra, "info", wide_file, "--slice", "1")["header"]["arch"] == "x86-64"
    bad = subprocess.run([vra, "info", wide_file], capture_output=True)
    assert bad.returncode and b"0x100001000" in bad.stderr
    return records


def projects(vra, records, root):
    path = root / "mixed"
    fat(path, records[:2])
    for order in ((0, 1), (1, 0)):
        db = root / f"project-{order[0]}.sqlite"
        common = ("--project", db)
        for i in order:
            opts = ("--slice", str(i), *common)
            assert query(vra, "annotations", path, *opts) == {"comments": {}, "names": {}}
            run(vra, "open", path, *opts, input=f"rename 0x10000 local{i}\ncomment 0x10000 note{i}\nsave\nquit\n".encode())
            query(vra, "ir", path, "--at", "0x10000", *opts)
        for i in reversed(order):
            opts = ("--arch", ("arm64", "x86_64")[i], *common)
            assert query(vra, "annotations", path, *opts) == {
                "comments": {"65536": f"note{i}"}, "names": {"65536": f"local{i}"}}
            warm = subprocess.run([vra, "ir", path, "--function", f"local{i}", "--json", "--cache-stats", *opts],
                                  capture_output=True, check=True)
            assert b"misses=0" in warm.stderr, warm.stderr
            thin = root / ("alpha.o", "beta.o")[i]
            assert json.loads(warm.stdout) == query(vra, "ir", thin, "--at", "65536")
        assert query(vra, "annotations", path, *common)["names"] == {"65536": "local0"}

    # Shell selectors switch the active view and its saved seek / annotations.
    lines = run(vra, "open", path, "--arch", "arm64", *common,
                input=b"info --slice 1 --json\nannotations --json\ninfo --arch arm64 --json\nquit\n").splitlines()
    assert json.loads(lines[0])["header"]["arch"] == "x86-64"
    assert json.loads(lines[1])["names"] == {"65536": "local1"}
    assert json.loads(lines[2])["header"]["arch"] == "arm64"


def byte_order(vra, records, root):
    # A big-endian 32-bit PowerPC MH_OBJECT with zero load commands.
    payload = struct.pack(">7I", 0xfeedface, 18, 0, 1, 0, 0, 0)
    for wide in (False, True):
        for order in ("<", ">"):
            path = root / "mixed-endian"
            fat(path, [records[0], (18, 0, payload)], wide, order)
            h = query(vra, "info", path, "--arch", "powerpc")["header"]
            assert (h["bits"], h["big_endian"], h["arch"]) == (32, True, "powerpc")
            assert query(vra, "commands", path, "--slice", "1") == []


def command_offsets(raw):
    # Linked fixtures below are little-endian MH_MAGIC_64. This reader is independent of vra.
    assert raw[:4] == bytes.fromhex("cffaedfe")
    count, total = struct.unpack_from("<II", raw, 16)
    result = {}
    offset = 32
    for _ in range(count):
        cmd, size = struct.unpack_from("<II", raw, offset)
        result[cmd] = offset
        offset += size
    assert offset == 32 + total
    return result


def metadata(vra, linker, records, root):
    kwargs = ("-platform_version", "macos", "12.0", "12.0", "-fixup_chains")
    lib = root / "libalpha.dylib"
    for flags, out, kind in [
        (("-dylib", "-install_name", "@rpath/libalpha.dylib", "-current_version", "3.2.1",
          "-compatibility_version", "2.0"), lib, "Dynamic"),
        (("-bundle",), root / "bundle", "Bundle"),
        (("-e", "_alpha"), root / "exe", "Executable"),
    ]:
        run(*linker, "-arch", "arm64", *kwargs, *flags, "-o", out, root / "alpha.o")
        filetype = struct.unpack_from("<I", out.read_bytes(), 12)[0]
        assert filetype == {"Dynamic": 6, "Bundle": 8, "Executable": 2}[kind]
        header = query(vra, "info", out)["header"]
        assert header["kind"] == kind
        assert header["arch"] == "arm64" and header["macho_exports"]["status"] == "present"
        assert any(x["name"] == "_alpha" and x["source"] == "LC_DYLD_EXPORTS_TRIE"
                   for x in query(vra, "exports", out))
        assert query(vra, "disasm", out, "--function", "_alpha")["instructions"]
        wrapped = root / "linked-universal"
        fat(wrapped, [records[1], (ARM64, 0, out.read_bytes())], wide=True)
        assert query(vra, "decompile", wrapped, "--arch", "arm64", "--function", "_alpha") == query(vra, "decompile", out, "--function", "_alpha")
    raw = lib.read_bytes()
    positions = command_offsets(raw)
    trie, starts, symtab = (positions[k] for k in (0x80000033, 0x26, 2))
    off, size = struct.unpack_from("<II", raw, trie + 8)
    assert size > 0
    cmds = {row["name"]: row for row in query(vra, "commands", lib)}
    assert (cmds["LC_ID_DYLIB"]["current_version"], cmds["LC_ID_DYLIB"]["compatibility_version"],
            cmds["LC_ID_DYLIB"]["install_name"]) == ("3.2.1", "2.0.0", "@rpath/libalpha.dylib")
    assert cmds["LC_BUILD_VERSION"]["minos"] == "12.0.0"
    assert (cmds["LC_DYLD_EXPORTS_TRIE"]["dataoff"], cmds["LC_DYLD_EXPORTS_TRIE"]["datasize"]) == (off, size)
    assert cmds["LC_FUNCTION_STARTS"]["datasize"] > 0
    alpha, = query(vra, "symbols", lib, "--filter", "_alpha")
    assert alpha["source"] == "LC_SYMTAB"
    for state in ("absent", "empty", "malformed"):
        damaged = bytearray(raw)
        if state == "absent":
            struct.pack_into("<I", damaged, trie, 0x76543210)
        elif state == "empty":
            struct.pack_into("<II", damaged, trie + 8, 0, 0)
        else:
            struct.pack_into("<I", damaged, trie + 12, 1)
            damaged[off] = 0xff
        file = root / f"exports-{state}"
        offsets = fat(file, [records[1], (ARM64, 0, damaged)])
        opts = ("--slice", "1")
        info = query(vra, "info", file, *opts)
        assert info["header"]["macho_exports"]["status"] == state
        assert query(vra, "symbols", file, "--filter", "_alpha", *opts) == [alpha]
        if state == "malformed":
            err = subprocess.run([vra, "exports", file, *opts], capture_output=True)
            assert err.returncode and all(s.encode() in err.stderr for s in
                ("slice 1", "LC_DYLD_EXPORTS_TRIE", hex(offsets[1] + trie), hex(offsets[1] + off))), err
            assert info["warnings"] and query(vra, "info", file)["header"]["arch"] == "x86-64"
            # Remove nlist evidence as well. The independent function-start stream survives.
            struct.pack_into("<I", damaged, symtab + 12, 0)
            fat(file, [records[1], (ARM64, 0, damaged)])
            funcs = query(vra, "functions", file, *opts)
            assert any(f["address"] == alpha["address"] and f["evidence"] == "LC_FUNCTION_STARTS" for f in funcs)
        elif state == "empty":
            assert query(vra, "exports", file, *opts) == [] and not info["warnings"]
        else:
            assert query(vra, "exports", file, *opts)[0]["source"] == "LC_SYMTAB"
    damaged = bytearray(raw)
    struct.pack_into("<I", damaged, starts + 8, len(raw) + 100)
    invalid_starts = root / "bad-starts"
    invalid_starts.write_bytes(damaged)
    assert "LC_FUNCTION_STARTS" in " ".join(query(vra, "info", invalid_starts)["warnings"])
    assert query(vra, "exports", invalid_starts) == query(vra, "exports", lib)
    # Corrupt nlist offsets and string indices independently. Inspect original command fields.
    for flaw in ("symbol-offset", "name-index"):
        bad = bytearray(raw)
        nlist = struct.unpack_from("<I", raw, symtab + 8)[0]
        struct.pack_into("<I", bad, (symtab + 8 if flaw == "symbol-offset" else nlist), 0xffffffff)
        path = root / flaw
        fat(path, [records[1], (ARM64, 0, bad)])
        opts = ("--arch", "arm64")
        info = query(vra, "info", path, *opts)
        assert any("LC_SYMTAB" in msg and "slice 1" in msg for msg in info["warnings"]), info
        assert query(vra, "exports", path, *opts) == query(vra, "exports", lib)
        symbols = query(vra, "symbols", path, "--filter", "_alpha", *opts)
        assert symbols[0]["address"] == alpha["address"] and symbols[0]["source"] == "LC_DYLD_EXPORTS_TRIE"
        cmd, = [r for r in query(vra, "commands", path, *opts) if r["name"] == "LC_SYMTAB"]
        assert cmd["symoff"] == (0xffffffff if flaw == "symbol-offset" else nlist)
    return lib


def apple_tools(vra, root, lib):
    import re
    mixed = root / "mixed"
    listing = run("lipo", "-detailed_info", mixed).decode()
    rows = query(vra, "slices", mixed)
    for i, block in enumerate(re.split(r"(?m)^architecture ", listing)[1:]):
        row = rows[i]
        assert re.search(rf"(?m)^\s*offset {row['offset']}$", block)
        assert re.search(rf"(?m)^\s*size {row['size']}$", block)
        assert f"align 2^{row['align']} " in block
        arch = block.splitlines()[0]
        name = ("_alpha", "_beta")[i]
        nm = run("nm", "-arch", arch, mixed).decode()
        value = int(re.search(rf"(?m)^([\da-fA-F]+)\s+T\s+{name}$", nm)[1], 16)
        sym, = query(vra, "symbols", mixed, "--arch", arch, "--filter", name)
        text, = query(vra, "sections", mixed, "--arch", arch, "--filter", "__text")
        assert sym["address"] - text["address"] + text["original_address"] == value
    assert len(re.findall(r"(?m)^architecture ", listing)) == len(rows)
    nm = run("nm", "-arch", "arm64", lib).decode()
    sym, = query(vra, "symbols", lib, "--arch", "arm64", "--filter", "_alpha")
    assert int(re.search(r"(?m)^([a-fA-F0-9]+)\s+T\s+_alpha$", nm)[1], 16) == sym["address"]
    check_otool(vra, lib)


def check_otool(vra, path):
    import re
    dump = run("otool", "-l", path).decode()
    commands = {row["name"]: row for row in query(vra, "commands", path)}
    for name in ("LC_ID_DYLIB", "LC_BUILD_VERSION", "LC_DYLD_EXPORTS_TRIE", "LC_FUNCTION_STARTS"):
        row = commands[name]
        block = next(b for b in dump.split("Load command") if re.search(rf"\bcmd {name}\b", b))
        for key in ("dataoff", "datasize"):
            if key in row:
                assert int(re.search(rf"\b{key} (\d+)", block)[1]) == row[key]
        if name == "LC_ID_DYLIB":
            assert row["install_name"] in block
            for key in ("current_version", "compatibility_version"):
                assert key.replace("_", " ") + " " + row[key] in block
        if name == "LC_BUILD_VERSION":
            for key in ("minos", "sdk"):
                version = re.search(rf"\b{key} ([\d.]+)", block)[1].split(".")
                assert ".".join((version + ["0", "0"])[:3]) == row[key]


def authenticated(vra, file, symbol, key, reg, modifier):
    opts = ("--function", symbol)
    asm = query(vra, "disasm", file, *opts)["instructions"]
    branch, = [i for i in asm if i["mnemonic"] in ("braa", "brab", "braaz", "brabz")]
    site = branch["address"]
    cfg = query(vra, "cfg", file, *opts)
    block, = [b for b in cfg["blocks"] if b["end"] == site + 4]
    edge, = block["edges"]
    assert edge["target"] is None and not edge["local"]
    op, operands = edge["target_expression"]["args"]
    assert op == key and [a["args"] for a in operands] == [reg, modifier]
    assert operands[1]["op"] == ("constant" if modifier == 0 else "register")
    for opt in ((), ("--unoptimized",)):
        ir = query(vra, "ir", file, *opts, *opt)
        jump, = [n for b in ir["blocks"] for n in b["nodes"] if n["kind"] == "jump" and site in n["sources"]]
        assert jump["expr"]["args"][0] == key
        assert not any(n["kind"] == "opaque" and n.get("text", "").split(" ")[0] in
                       ("movk", "autda", "pacibsp", "autibsp") for b in ir["blocks"] for n in b["nodes"])
        pseudo = query(vra, "decompile", file, *opts, *opt)
        line, = [i for i, line in enumerate(pseudo["lines"], 1)
                 if site in line["instructions"] and "branch_indirect(" + key in line["text"]]
        assert line in pseudo["assembly_to_lines"][str(site)] and line in pseudo["ir_to_lines"][jump["id"]]


def arm64e(vra, cc, root):
    obj = root / "auth_branch.o"
    run(cc, "-target", "arm64e-apple-macos12", "-c", Path(__file__).parent / "fixtures/auth_branch.s", "-o", obj)
    for sym, key, pointer, mod in [("_dispatch", "ia", "x1", "x16"), ("_key_b", "ib", "x2", "sp"),
                                   ("_zero_a", "ia", "x3", 0), ("_zero_b", "ib", "x4", 0)]:
        authenticated(vra, obj, sym, "ptrauth_auth_" + key, pointer, mod)
    nodes = query(vra, "ir", obj, "--function", "_dispatch", "--unoptimized")["blocks"][0]["nodes"]
    assignments = [(n["dest"].split("_")[0], n["expr"]["args"][0])
                   for n in nodes if n["kind"] == "assign" and n["expr"]["op"] == "apply"]
    assert ("x30", "ptrauth_sign_ib") in assignments and ("x30", "ptrauth_auth_ib") in assignments
    assert ("x3", "ptrauth_auth_da") in assignments
    retained=query(vra, "ir", obj, "--function", "_dispatch")["blocks"][0]["nodes"]
    assert any(n["expr"]["op"] == "apply" and n["expr"]["args"][0] == "ptrauth_auth_ib" for n in retained)
    from matrix import eval_expr
    for sym in ("_lanes", "_short_lanes"):
        for opt in ((), ("--unoptimized",)):
            nodes = query(vra, "ir", obj, "--function", sym, *opt)["blocks"][0]["nodes"]
            for value in (0, 0xffffffffffffffff, 0x123456789abcdef0):
                state = {"x0_in": value}
                for n in nodes:
                    result = eval_expr(n["expr"], state, {})
                    if n["dest"]:
                        state[n["dest"]] = result
                assert nodes[-1]["kind"] == "return"
                assert result == (0x12344321abcd if sym == "_lanes" else 0x12340000 | (value & 0xffff))


def call_edges(vra, cc, root):
    obj = root / "call_edges.o"
    run(cc, "-target", "arm64-apple-macos12", "-c", Path(__file__).parent / "fixtures/call_edges.s", "-o", obj)
    opts = ("--function", "_call_regs")
    nodes = query(vra, "ir", obj, *opts, "--unoptimized")["blocks"][0]["nodes"]
    call, = [n for n in nodes if n["kind"] == "call"]
    assert call["call"]["name"] == "_offset" and call["call"]["parameters"][0]["register"] == "x0"
    outputs = {s.removesuffix("_" + call["id"]) for s in call["outputs"]}
    assert {"x0", "x9", "x30", "memory"} <= outputs and not {"x19", "sp"} & outputs
    adds = [n["expr"]["args"][1] for n in nodes if n["expr"]["op"] == "apply" and n["expr"]["args"][0] == "add"]
    assert any(a[0]["args"] == call["call"]["result_ssa"] and a[1]["args"].startswith("x19_i") for a in adds)
    assert any(a[1]["args"] == "x9_" + call["id"] for a in adds)

    p = query(vra, "ir", obj, "--function", "_check_low")
    # _offset can return 0x100000000. A low-word zero check cannot prove that x0 is zero.
    from call_matrix import evaluate
    low, = [e for e in p["return_evidence"]["exits"] if e.get("condition")]
    assert low["condition"]["bits"] == 32 and low["condition"]["equals"] == 0
    assert low["origin"] == "forwarded_call_result" and low["value"]["op"] == "value"
    assert evaluate(p, [0xffffffff], {}) == ([("offset", [0xffffffff])], 0x100000000)


def corevideo(vra, path):
    symbol = "_CVPixelBufferGetWidth"
    info = query(vra, "info", path)
    assert info["header"]["macho_exports"]["status"] == "empty"
    assert query(vra, "exports", path) == []
    row, = [s for s in query(vra, "symbols", path, "--filter", symbol) if s["name"] == symbol]
    assert row["source"] == "LC_SYMTAB"
    authenticated(vra, path, symbol, "ptrauth_auth_ia", "x1", "x16")
    opts = ("--function", symbol)
    instructions = query(vra, "disasm", path, *opts)["instructions"]
    bl, = [i for i in instructions if i["mnemonic"] == "bl"]
    cbz, = [i for i in instructions if i["mnemonic"] == "cbz"]
    ret, = [i for i in instructions if i["mnemonic"] == "retab"]
    ir = query(vra, "ir", path, *opts)
    nodes = [n for b in ir["blocks"] for n in b["nodes"]]
    call, = [n for n in nodes if n["kind"] == "call"]
    proto = call["call"]
    assert proto["target"] == bl["target"] and "_getCVImageBuffer" in proto["name"]
    assert not proto["complete"] and proto["return_type"] is None
    assert call["sources"] == [bl["address"]] and call["expr"]["args"][1][1:] == [
        {"op": "value", "args": "x0_in", "bits": 64}]
    signature = query(vra, "signature", path, *opts)["inferred"]
    assert signature == ir["signature"] and signature["parameters"][0]["evidence"] == [bl["address"]]
    branch, = [n for n in nodes if n["kind"] == "branch" and cbz["address"] in n["sources"]]
    assert branch["expr"]["args"] == ["eq", [
        {"op": "value", "args": proto["result_ssa"], "bits": 64},
        {"op": "constant", "args": 0, "bits": 64}]]
    zero, = [n for n in nodes if n["kind"] == "return"]
    assert zero["expr"] == {"op": "constant", "args": 0, "bits": 64}
    assert set(zero["sources"]) == {cbz["address"], ret["address"]}
    view = query(vra, "decompile", path, *opts)
    evidence = view["return_evidence"]
    assert evidence == ir["return_evidence"] == query(vra, "signature", path, *opts)["return_evidence"]
    assert evidence["declared_type"] is None and evidence["declaration_provenance"] is None
    exit, = evidence["exits"]
    assert exit["instruction"] == ret["address"] and exit["origin"] == "branch_condition"
    assert exit["value"] == zero["expr"] and exit["register_value"]["args"] == proto["result_ssa"]
    assert exit["condition"]["instruction"] == cbz["address"] and exit["condition"]["bits"] == 64
    assert exit["definition_instructions"] == [bl["address"]]
    lines = view["lines"]
    access, = [i for i in instructions if i["mnemonic"] == "ldr" and "#0x78" in i["arguments"]]
    stride, = [i for i in instructions if i["mnemonic"] == "mov" and "#0x110" in i["arguments"]]
    add, = [i for i in instructions if i["mnemonic"] == "add" and i["arguments"] == "x16, x16, x17"]
    for instruction, displacement in [(access, "0x78"), (add, "0x110"), (stride, "0x110")]:
        assert any("(u8 *)" in lines[l-1]["text"] and displacement in lines[l-1]["text"]
                   for l in view["assembly_to_lines"][str(instruction["address"])])
    assert view["omitted_frame"] and not any("goto " in l["text"] for l in lines)
    from frame_matrix import cfg_path, displayed_path
    cfg = query(vra, "cfg", path, *opts)
    for null in (False, True):
        for dispatch in (False, True):
            decisions = {"cbz": null, "tbz": dispatch}
            assert displayed_path(view, instructions, decisions) == cfg_path(cfg, instructions, decisions)
    result = "result_" + call["id"]
    assert any(result in l["text"] and "(x0_in)" in l["text"] for l in lines if bl["address"] in l["instructions"])
    assert any(result + " == 0" in l["text"] for l in lines if cbz["address"] in l["instructions"])
    assert any("return 0;" in l["text"] for l in lines if ret["address"] in l["instructions"])
    if sys.platform == "darwin":
        check_otool(vra, path)
        import re
        nm = run("nm", "-arch", "arm64e", path).decode()
        assert int(re.search(rf"(?m)^([a-fA-F0-9]+)\s+[Tt]\s+{symbol}$", nm)[1], 16) == row["address"]


def verify(vra, cc, root):
    root = root / "macho"
    root.mkdir()
    records = selection(vra, cc, root)
    byte_order(vra, records, root)
    projects(vra, records, root)
    if driver := shutil.which("ld64.lld"):
        linker = [driver]
    elif driver := shutil.which("lld") or shutil.which("ld.lld"):
        # Distribution packages can ship LLD without the Mach-O driver symlink.
        linker = [driver, "-flavor", "darwin"]
    elif sys.platform == "darwin":
        linker = ["ld"]
    else:
        raise RuntimeError("the linked Mach-O fixtures require LLVM LLD with its Darwin driver")
    lib = metadata(vra, linker, records, root)
    if sys.platform == "darwin":
        apple_tools(vra, root, lib)
    arm64e(vra, cc, root)
    call_edges(vra, cc, root)
    from frame_matrix import assembly
    assembly(vra, cc, root)
    print("Mach-O slice selection, project isolation, metadata recovery and ARM64e rendering passed")


if __name__ == "__main__":
    import argparse
    import tempfile
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vra", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--corevideo", type=Path, help="also check the local empty-trie/CoreVideo regression image")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        verify(args.vra.resolve(), args.cc, Path(tmp))
    if args.corevideo:
        corevideo(args.vra.resolve(), args.corevideo)
        print("CoreVideo regression passed")
