"""Compile and execute the actual rendered Mach-O getter and setter expressions."""
import argparse
import ctypes as ct
from pathlib import Path
import re
import tempfile

from macho_matrix import query, run

FIXTURE = Path(__file__).resolve().parent / "fixtures/fields.c"
FUNCTIONS = ("get_width", "set_width", "next_width", "padding", "partial", "previous",
             "set_previous", "ambiguous", "get_delta", "indexed", "partial_member", "set_partial",
             "after_array", "get_data", "set_data")


def host_function(name, lines):
    # Adapt the simulator stack and the function's linkage name. Keep the
    # renderer’s address expressions, integer widths and pointer declarations verbatim.
    header = re.sub(rf"\b_?{name}\(", f"rendered_{name}(", lines[0]["text"], count=1)
    body = [header, "_Alignas(16) unsigned char frame[256]; uintptr_t sp_in=(uintptr_t)(frame+128);"]
    slots = []
    for l in lines[1:]:
        text = l["text"]
        slot = re.fullmatch(r"\s*(u\d+) &(\w+) = stack_ref<\1>\(entry_sp, (-?\d+)\);", text)
        if slot:
            ty, var, off = slot.groups()
            body.append(f"#define {var} (*({ty} *)(sp_in + ({off})))")
            slots.append(var)
        else:
            body.append(text)
    body.extend("#undef " + s for s in slots)
    return "\n".join(body)


def check_functions(lib):
    memory = (ct.c_ubyte * 96)()
    for i in range(len(memory)):
        memory[i] = (17 * i + 3) & 255
    # Base is inside the array so the previous-element access is valid.
    base = 16
    def put(offset, data):
        memory[base + offset:base + offset + len(data)] = data
    put(4, bytes.fromhex("12345678"))
    put(32, bytes.fromhex("deadbeef"))
    def word(off):
        return int.from_bytes(bytes(memory[base+off:base+off+4]), "little")
    pointer = ct.byref(memory, base)
    assert word(4) != word(32)
    for name, expected in (("get_width", word(4)), ("after_array", word(4)), ("next_width", word(12)),
                           ("padding", memory[base+2]), ("partial", memory[base+5]),
                           ("previous", word(-4)), ("ambiguous", word(0)),
                           ("partial_member", memory[base+5]), ("indexed", word(20))):
        fn = getattr(lib, "rendered_" + name)
        fn.argtypes = [ct.c_void_p] + ([ct.c_ulong] if name == "indexed" else [])
        fn.restype = ct.c_uint32 if name not in ("padding", "partial", "partial_member") else ct.c_uint8
        got = fn(pointer, 2) if name == "indexed" else fn(pointer)
        assert got == expected, (name, hex(got), hex(expected))
    address = ct.addressof(memory) + 64
    put(8, address.to_bytes(8, "little"))
    lib.rendered_get_data.argtypes, lib.rendered_get_data.restype = [ct.c_void_p], ct.c_void_p
    assert lib.rendered_get_data(pointer) == address
    expected = bytearray(memory)
    expected[base+8:base+16] = (address+4).to_bytes(8, "little")
    lib.rendered_set_data.argtypes, lib.rendered_set_data.restype = [ct.c_void_p, ct.c_void_p], None
    lib.rendered_set_data(pointer, address + 4)
    assert bytes(memory) == expected
    put(4, (-317).to_bytes(2, "little", signed=True))
    lib.rendered_get_delta.argtypes, lib.rendered_get_delta.restype = [ct.c_void_p], ct.c_int64
    assert lib.rendered_get_delta(pointer) == -317
    for name, off, val, size in (("set_width", 4, 0x890abcde, 4),
                                 ("set_previous", -4, 0xfb133754, 4), ("set_partial", 5, 0xae, 1)):
        expected = bytearray(memory)
        expected[base+off:base+off+size] = val.to_bytes(size, "little")
        fn = getattr(lib, "rendered_" + name)
        fn.argtypes, fn.restype = [ct.c_void_p, ct.c_uint32 if size == 4 else ct.c_uint8], None
        fn(pointer, val)
        assert bytes(memory) == expected, (name, bytes(memory).hex(), expected.hex())


def check(vra, cc, folder, image, debug, raw):
    options = ["--debug-file", debug] if debug else []
    options += ["--unoptimized"] if raw else []
    # The stripped setter's return carries no source value. This host shim only
    # lets its caller regain control to inspect the bytes it wrote.
    source = ['#include <stdint.h>', '#define return_control() return 0', f'#include "{FIXTURE}"',
              '_Static_assert(sizeof(Pixel)==8 && __builtin_offsetof(Pixel,width)==4,"fixture layout");',
              'typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;',
              'typedef int8_t i8; typedef int16_t i16; typedef int32_t i32; typedef int64_t i64;',
              'typedef Pixel *ptr; typedef uintptr_t unknown;', '#define shl(a,b) ((u64)(a) << (b))']
    for name in FUNCTIONS:
        args = ["--function", name]
        view = query(vra, "decompile", image, *args, *options)
        asm = query(vra, "disasm", image, *args)["instructions"]
        write = name.startswith("set_")
        heap, = [i for i in asm if i["mnemonic"].startswith("st" if write else "ld")
                 and not any(op.get("base") in ("sp", "fp", "x29") for op in i["operands"])]
        lines = [view["lines"][i-1] for i in view["assembly_to_lines"][str(heap["address"])]]
        traced = [l["text"] for l in lines if ("->" in l["text"] or ".width" in l["text"] or "*(" in l["text"])]
        assert traced and any(heap["address"] in l["instructions"] for l in lines), (name, lines)
        access = "\n".join(traced)
        if debug:
            field = {"get_width":"p->width", "set_width":"p->width = w", "next_width":"p[1].width",
                     "get_delta":"p->delta", "after_array":"p->width", "get_data":"p->data", "set_data":"p->data ="}.get(name)
            if field:
                assert field in access, (name, access)
            if name in ("partial", "padding", "previous", "ambiguous", "partial_member", "set_partial"):
                assert "->" not in access and ".width" not in access, access
            if name in ("partial", "partial_member", "set_partial"):
                assert "volatile u8" in access, access
            if name in ("partial", "padding", "previous", "ambiguous"):
                assert "const " in access, access
        else:
            assert "->" not in access and ".width" not in access, access
        source.append(host_function(name, view["lines"]))
    if debug:
        result = query(vra, "decompile", image, "--function", "returned_width", *options)
        asm = query(vra, "disasm", image, "--function", "returned_width")["instructions"]
        load, = [i for i in asm if i["mnemonic"] == "ldr" and i["arguments"].endswith("#4]")]
        traced = [result["lines"][i-1]["text"] for i in result["assembly_to_lines"][str(load["address"])]]
        assert any(re.search(r"result_i[0-9a-f]+_0->width", t) for t in traced), traced
        if not raw:
            source.append(host_function("returned_width", result["lines"]))
    stem = f"rendered-{bool(debug)}-{raw}"
    src, out = folder / (stem + ".c"), folder / (stem + ".dylib")
    src.write_text("\n".join(source))
    # Veyra's machine registers are integers and can hold pointer values.
    # Allow those assignments; pointer arithmetic still obeys the displayed C types.
    run(cc, "-std=c11", "-O0", "-Wno-int-conversion", "-fno-strict-aliasing", "-dynamiclib", src, "-o", out)
    lib = ct.CDLL(str(out))
    check_functions(lib)
    if debug and not raw:
        pixels = (ct.c_uint32 * 4)(0, 19, 0, 57)
        lib.rendered_returned_width.argtypes, lib.rendered_returned_width.restype = [ct.c_void_p], ct.c_uint32
        assert lib.rendered_returned_width(pixels) == 57


def verify(vra, cc, root):
    for arch in ("arm64", "arm64e"):
        for opt in (0, 2):
            folder = root / f"fields-{arch}-{opt}"
            folder.mkdir()
            obj, image = folder / "fields.o", folder / "fields.dylib"
            run(cc, "-arch", arch, "-g", f"-O{opt}", "-c", FIXTURE, "-o", obj)
            run(cc, "-arch", arch, "-dynamiclib", obj, "-o", image)
            run("dsymutil", image)
            companion = folder / "fields.dylib.dSYM/Contents/Resources/DWARF/fields.dylib"
            for debug in (None, companion):
                for raw in (False, True):
                    check(vra, cc, folder, image, debug, raw)
    print("Executed rendered ARM64/ARM64e loads and stores at both optimization levels with and without DWARF")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--vra", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        verify(args.vra.resolve(), args.cc, Path(tmp))
