"""Compare effect paths in the decoded CFG and the structured Mach-O display."""
from pathlib import Path
import re

from macho_matrix import query, run


def conditions_and_events(asm):
    conditions, events = {}, {}
    for i in asm:
        op, pc = i["mnemonic"], i["address"]
        if op in ("cbz", "tbz"):
            conditions[pc] = op
        elif op == "retab":
            events[pc] = ["authenticate_return", "retab"]
        elif op in ("bl", "brk", "braa", "ret", "autibsp"):
            events[pc] = [op]
        elif op in ("str", "stur"):
            events[pc] = ["store"]
    return conditions, events


def cfg_path(cfg, asm, decisions):
    conditions, events = conditions_and_events(asm)
    blocks = {b["address"]: b for b in cfg["blocks"]}
    pc, result = cfg["entry"], []
    for _ in blocks:
        b = blocks[pc]
        for i in asm:
            if pc <= i["address"] < b["end"]:
                result.extend((e, i["address"]) for e in events.get(i["address"], []))
        edges = b["edges"]
        if len(edges) == 2:
            edge = edges[0 if decisions[conditions[b["end"] - 4]] else 1]
        elif len(edges) == 1:
            edge = edges[0]
        else:
            return result
        if not edge["local"]:
            return result
        pc = edge["target"]
    raise AssertionError("unexpected loop")


def displayed_path(p, asm, decisions):
    conditions, events = conditions_and_events(asm)
    active, result = [True], []
    lines = p["lines"]
    labels = {l["text"].strip()[:-1]: i for i, l in enumerate(lines) if l["text"].strip().endswith(":")}
    index = 1
    for _ in range(2 * len(lines)):
        line = lines[index]
        index += 1
        text = line["text"].strip()
        sites = line["instructions"]
        if text.startswith("if ("):
            assert text.endswith("{"), text
            pc, = [s for s in sites if s in conditions]
            predicate = conditions[pc]
            assert (" == 0" if predicate == "cbz" else "tbz(") in text, text
            active.append(active[-1] and (decisions[predicate] != text.startswith("if (!(")))
        elif text == "} else {":
            active[-1] = active[-2] and not active[-1]
        elif text == "}":
            active.pop()
        elif active[-1]:
            if text.startswith("goto "):
                index = labels[text.removeprefix("goto ").removesuffix(";")]
                continue
            if "increment(" in text or "_getCVImageBuffer" in text:
                op = "bl"
            elif text.startswith("*(u32*)") or text.startswith("*(u64*)"):
                op = "store"
            elif text.startswith("require_authentication("):
                op = "authenticate_return"
            elif " = ptrauth_auth_ib(" in text:
                op = "autibsp"
            elif text.startswith("branch_indirect("):
                op = "braa"
            elif text.startswith("stop("):
                op = "brk"
            elif text.startswith("return "):
                op = next(op for op in ("ret", "retab") if any(op in events.get(s, []) for s in sites))
            else:
                continue
            pc, = [s for s in sites if op in events.get(s, [])]
            result.append((op, pc))
            if op in ("brk", "braa", "ret", "retab"):
                return result
    raise AssertionError("missing terminal effect")


def assembly(vra, cc, root):
    for arch in ("arm64", "arm64e"):
        obj = root / f"frame-paths-{arch}.o"
        run(cc, "-target", arch + "-apple-macos12", "-march=armv8.3-a", "-c",
            Path(__file__).parent / "fixtures/frame_paths.s", "-o", obj)
        for name in ("frame_paths", "shared"):
            args = ("--function", name)
            p = query(vra, "decompile", obj, *args)
            asm = query(vra, "disasm", obj, *args)["instructions"]
            cfg = query(vra, "cfg", obj, *args)
            assert p["omitted_frame"]
            for null in (False, True):
                for dispatch in (False, True):
                    decisions = {"cbz": null, "tbz": dispatch}
                    expected = cfg_path(cfg, asm, decisions)
                    assert displayed_path(p, asm, decisions) == expected
                    if name == "frame_paths":
                        assert [e for e, _ in expected] == (["bl", "authenticate_return", "retab"] if null else
                                                           ["bl", "store", "autibsp", "braa" if dispatch else "brk"])
            text = "\n".join(l["text"] for l in p["lines"])
            if name == "shared":
                hits = [b["address"] for b in cfg["blocks"] if sum(e["target"] == b["address"] for pred in
                        cfg["blocks"] for e in pred["edges"]) > 1]
                assert len(hits) == 1 and f"L_{hits[0]:x}:" in text and text.count("_increment(") == 1
            else:
                assert "goto " not in text and "require_authentication" in text
        for name in ("partial", "missing_restore", "escape", "released", "outgoing_record"):
            args = ("--function", name)
            p = query(vra, "decompile", obj, *args)
            assert not p.get("omitted_frame")
            asm = query(vra, "disasm", obj, *args)["instructions"]
            for i in asm:
                if i["mnemonic"] in ("stp", "ldp", "str", "bl"):
                    assert p["assembly_to_lines"][str(i["address"])], (name, i)
    print("Mach-O frame ranges, multiple exits, escape, overlap, shared epilogue and effect paths passed")


def compiled(vra, image, flags, opt):
    pseudo = query(vra, "decompile", image, "--function", "score", *flags)
    lines = pseudo["lines"]
    assert len(lines) == 4 and "twice(" in lines[1]["text"] and "+ 3" in lines[1]["text"]
    assert "return " in lines[2]["text"] and "+ 7" in lines[2]["text"]
    asm = query(vra, "disasm", image, "--function", "score")["instructions"]
    omitted = {o["ir"] for o in pseudo["omitted_frame"]}
    assert all(pseudo["ir_to_lines"][id] == [] for id in omitted)
    assert any(o["reason"] == "save frame record" for o in pseudo["omitted_frame"])
    if opt == 0:
        spill = [i for i in asm if re.fullmatch("st(?:r|ur)|ld(?:r|ur)", i["mnemonic"])]
        assert spill and all(i["address"] in lines[1]["instructions"] for i in spill)
        copy, = pseudo["folded_argument_copies"]
        assert copy["bits"] == 32 and [i["address"] for i in spill] == [copy["store"], copy["load"]]
        assert f'entry_sp{copy["entry_sp_offset"]:+}' in lines[1]["text"]
    for name in ("outgoing", "address_taken"):
        args = ("--function", name, *flags)
        view = query(vra, "decompile", image, *args)
        ir = query(vra, "ir", image, *args, "--unoptimized")
        # Every actual stack slot outside the frame record still has a rendered
        # read/write on this fixture, including the ninth argument at SP.
        for slot in ir["frame"]["slots"]:
            if slot["bits"] == 32:
                assert all(view["assembly_to_lines"][str(pc)] for pc in slot["reads"] + slot["writes"])
        text = "\n".join(l["text"] for l in view["lines"])
        assert "stack_ref" in text and ("put(" if name == "address_taken" else "ninth(") in text

    from call_matrix import evaluate
    for options in ((), ("--unoptimized",)):
        ir = query(vra, "ir", image, "--function", "early_write", *flags, *options)
        for flag in (0, 19):
            memory = {0x2000: 42}
            calls, result = evaluate(ir, [flag, 0x2000], memory)
            if flag:
                assert (calls, result, memory[0x2000]) == ([("put", [0x2000, flag])], flag + 2, flag)
            else:
                assert (calls, result, memory[0x2000]) == ([("twice", [3])], 7, 42)
