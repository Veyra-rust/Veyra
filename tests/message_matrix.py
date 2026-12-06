"""Exercise both Objective-C dispatch ABIs against a live runtime with two receiver classes."""
import ctypes
from pathlib import Path
import re
import signal
import subprocess

from fp_call_matrix import execute
from macho_matrix import query, run

FIX = Path(__file__).parent / "fixtures"
SEL = "combine:with:"


def build(cc, folder, arch, opt, form, wrapper_cc=None):
    folder.mkdir()
    args = ["-arch", arch, "-g", f"-O{opt}"]
    flag = "-fobjc-msgsend-selector-stubs" if form == "stub" else "-fno-objc-msgsend-selector-stubs"
    objects = []
    for src in ("message_use", "message_methods", "message_driver"):
        obj = folder / (src + ".o")
        compiler = [wrapper_cc or cc, flag] if src == "message_use" else [cc]
        run(*compiler, *args, "-c", FIX / (src + ".m"), "-o", obj)
        objects.append(obj)
    image = folder / "adjust"
    run(cc, *args, *objects, "-lobjc", "-o", image)
    run("dsymutil", image)
    return image


def native(image):
    return [tuple(map(int, line.split())) for line in run(image).splitlines()]


def check(vra, image, form, actual):
    debug = ("--debug-file", image.parent / "adjust.dSYM/Contents/Resources/DWARF/adjust")
    def get(cmd, fn, *opts):
        return query(vra, cmd, image, "--function", fn, *opts)
    callers = get("disasm", "_adjust")["instructions"]
    branch, = [i["address"] for i in callers if i["mnemonic"] in ("bl","blr","blraa","blraaz")]
    edge, = [e for e in query(vra, "callgraph", image) if e["from"] == branch and e["kind"] == "call"]
    dispatch = edge["objc_dispatch"]
    assert dispatch["dispatcher"] == "_objc_msgSend" and "libobjc" in dispatch["library"]
    assert edge["to"] == dispatch["stub_address"] and dispatch["implementation_address"] is None
    assert (dispatch["stub_section"] == "__objc_stubs") == (form == "stub")
    programs = {}
    for owner in ("Calculator", "Summer"):
        name = f"-[{owner} {SEL}]"
        programs[name] = get("ir", name, *debug)
    for flags in (debug, ()):
        p = programs["adjust"] = get("ir", "_adjust", *flags)
        listing = get("decompile", "_adjust", *flags)
        msg, = listing["messages"]
        node, = [n for b in p["blocks"] for n in b["nodes"] if n.get("message")]
        assert msg == node["message"] and msg["dispatch"] == dispatch
        assert msg["selector"] == SEL and msg["instruction"] == branch and msg["selector_reference"]
        assert len(msg["explicit_arguments"]) == 2 and all(a["bits"] == 32 for a in msg["explicit_arguments"])
        assert msg["prototype_status"] == ("declared" if flags else "inferred_runtime_encoding"), msg
        assert msg["receiver_class"] == ("Calculator" if flags else None) and bool(msg["declaration_dies"]) == bool(flags)
        assert {e["owner"] for e in msg["encodings"]} == {"Calculator", "Summer"}
        c = node["call"]
        assert c["target"] is None and c["return_type"]["bits"] == 32
        msgline, = (l for l in listing["lines"] if " combine:" in l["text"])
        assert "+ 5" in "\n".join(l["text"] for l in listing["lines"])
        assert set(msg["sources"]).issubset(msgline["instructions"])
        assert branch in msg["sources"]
        if flags:
            assert "[receiver combine:y with:x]" in msgline["text"], msgline
        if form == "stub":
            assert dispatch["stub_instructions"][0] == edge["to"]
            assert set(dispatch["stub_instructions"]).issubset(msg["sources"])
        else:
            load, = (i["address"] for i in callers if i["mnemonic"] == "ldr" and i["arguments"].startswith("x1,"))
            assert load in msg["sources"]
        # Every shuffle or reload into the explicit argument registers before bl belongs to the expression.
        moves = [i["address"] for i in callers if i["address"] < branch and i["mnemonic"] in ("mov","ldr","ldur") and
                 i["arguments"].split(",")[0] in ("x2","x3","w2","w3")]
        assert moves and set(moves).issubset(msg["sources"])
        token = 0x3440
        methods = {(0x9100, token): f"-[Calculator {SEL}]", (0xa100, token): f"-[Summer {SEL}]"}
        for k, ((receiver, sel), method) in enumerate(methods.items()):
            mem = dict(enumerate(sel.to_bytes(8, "little"), msg["selector_reference"]))
            if dispatch["dispatcher_pointer"]:
                ptr = dispatch["dispatcher_pointer"]
                assert ptr["symbol"] == "_objc_msgSend"
                mem.update(enumerate((0x5000).to_bytes(8,"little"),ptr["address"]))
            calls = []
            result = execute(programs, "adjust", {"x0": receiver, "x1": 9, "x2": 2}, calls,
                             memory=mem, runtime_targets=methods, candidate_register="x0")
            assert calls == [(method, {"x0": receiver, "x1": sel, "x2": 2, "x3": 9})]
            assert (ctypes.c_int32(result).value, 2, 9) == actual[k*3]
        dynamic = get("decompile", "_adjust_sel", *flags)
        m, = dynamic["messages"]
        assert m["selector"] is None and m["selector_reference"] is None and m["prototype_status"] == "runtime_selector"
        assert not m["explicit_arguments"] and not m["encodings"]
        assert any("objc_msgSend_unknown_signature(" in l["text"] for l in dynamic["lines"])
        if flags:
            assert any("objc_msgSend_unknown_signature(receiver, sel)" in l["text"] for l in dynamic["lines"])
        assert m["selector_origin"]["args"] == "x1_in"


def uncertainty(vra, cc, image):
    folder = image.parent
    # Drop both method implementations while retaining the linked selector and dispatcher.
    missing = folder / "caller_only.dylib"
    run(cc, "-arch", "arm64", "-dynamiclib", folder/"message_use.o", "-lobjc", "-o", missing)
    bare = query(vra, "decompile", missing, "--function", "_adjust")
    m, = bare["messages"]
    assert m["prototype_status"] == "missing_prototype" and m["selector"] == SEL and not m["explicit_arguments"]
    assert any("@selector(combine:with:)" in l["text"] for l in bare["lines"])

    # Give the two methods different encodings. Use otool's section layout to
    # relocate just Summer's relative types pointer to a same-length test string.
    other = folder/"encoding.o"
    run(cc, "-arch", "arm64", "-x", "c", "-c", "-", "-o", other,
        input=b'__attribute__((used)) static const char encoding[] = "I24@0:8i16i20";')
    clash = folder/"mixed_encodings"
    run(cc, "-arch", "arm64", folder/"message_driver.o", folder/"message_use.o",
        folder/"message_methods.o", other, "-lobjc", "-o", clash)
    run("dsymutil", clash)
    blob = bytearray(clash.read_bytes())
    sections = [(int(a,16), int(s,16), int(o)) for a,s,o in
                re.findall(r"\baddr (0x[0-9a-f]+)\s+size (0x[0-9a-f]+)\s+offset (\d+)", run("otool","-l",clash).decode())]
    string_file = blob.index(b"I24@0:8i16i20\x00")
    string_va, = [va+string_file-off for va,size,off in sections if off <= string_file < off+size]
    records = query(vra, "ir", clash, "--function", "_adjust")
    m, = [n["message"] for b in records["blocks"] for n in b["nodes"] if "message" in n]
    entry, = [e["entry"] for e in m["encodings"] if e["owner"]=="Summer"]
    field = entry + 4
    offset, = [off+field-va for va,size,off in sections if va <= field < va+size]
    blob[offset:offset+4] = (string_va-field).to_bytes(4, "little", signed=True)
    clash.write_bytes(blob)
    for flags in [(), ("--debug-file",folder/"mixed_encodings.dSYM/Contents/Resources/DWARF/mixed_encodings")]:
        output = query(vra,"decompile",clash,"--function","_adjust",*flags)
        m, = output["messages"]
        assert m["prototype_status"] == "conflicting_prototypes" and m["selector"] == SEL and not m["explicit_arguments"]
        assert {e["encoding"] for e in m["encodings"]} == {"i24@0:8i16i20","I24@0:8i16i20"}
        assert any("objc_msgSend_unknown_signature(" in l["text"] for l in output["lines"])


def can_run_arm64e(cc, root):
    # Probe the host's third-party arm64e execution ABI independently of the fixture.
    probe = root / "message-arm64e-probe"
    run(cc, "-arch", "arm64e", "-x", "objective-c", "-", "-lobjc", "-o", probe, input=b"""
        #import <objc/runtime.h>
        int main(void) { return sel_registerName("probe") == (SEL)0; }
    """)
    try:
        result = subprocess.run([probe], capture_output=True)
    except OSError as err:
        if err.errno == 86:  # Darwin EBADARCH
            return False
        raise
    if result.returncode == -signal.SIGKILL:
        return False
    result.check_returncode()
    return True


def verify(vra, cc, root):
    native_arm64e = can_run_arm64e(cc, root)
    if not native_arm64e:
        print("Host cannot launch the ARM64e probe. Comparing ARM64e IR with the native ARM64 fixture.")

    wrapper_cc = cc
    if subprocess.run([cc, "-fobjc-msgsend-selector-stubs", "-x", "objective-c", "-fsyntax-only", "-"],
                      input=b"", capture_output=True).returncode:
        # Upstream Clang lacks Apple's selector-stub switch. Compile the dispatch
        # fixture with the SDK compiler and keep the selected compiler for the methods.
        wrapper_cc = run("xcrun", "--find", "clang").decode().strip()
    for opt in (0, 2):
        for form in ("stub", "generic"):
            for arch in ("arm64", "arm64e"):
                image = build(cc, root / f"message-{arch}-{opt}-{form}", arch, opt, form, wrapper_cc)
                oracle = (root / f"message-arm64-{opt}-{form}/adjust"
                          if arch == "arm64e" and not native_arm64e else image)
                actual = native(oracle)
                assert actual == [(-2, 2, 9)]*2 + [(12, 2, 9)] + [(16, 2, 9)]*2 + [(12, 2, 9)]
                check(vra, image, form, actual)
                if (arch,opt,form) == ("arm64",2,"stub"):
                    uncertainty(vra, cc, image)
    print("Objective-C selector stubs, generic dispatch, runtime SEL and both receiver results passed")
