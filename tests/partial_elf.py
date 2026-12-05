"""Check independent ELF header and segment evidence in truncated executables."""
import json
from pathlib import Path
import struct
import subprocess


def verify(vra, cc, linker, root):
    source = Path(__file__).resolve().parent / "fixtures/portable.c"
    obj, full, partial = (root / n for n in ("segments.o", "segments-full", "segments-partial"))

    def query(command, path, *args):
        return json.loads(subprocess.check_output([vra, command, path, "--json", *args]))

    def reject(command, path):
        r = subprocess.run([vra, command, path, "--json"], capture_output=True)
        assert r.returncode == 1 and not r.stdout, (command, r)

    for arch, options in (("x86_64", []), ("i386", []), ("aarch64", []),
                          ("armv7", ["-mthumb"]), ("aarch64_be", [])):
        triple = arch + ("-unknown-linux-gnueabihf" if arch == "armv7" else "-unknown-linux-gnu")
        subprocess.run([cc, "-target", triple, *options, "-O2", "-ffreestanding",
                        "-c", source, "-o", obj], check=True)
        subprocess.run([linker, "-e", "add_three", "-o", full, obj], check=True)
        header = query("headers", full)
        segments = query("segments", full)
        expected = query("disasm", full, "--function", "add_three")["instructions"]
        data = full.read_bytes()
        assert 0 < header["section_table_offset"] < len(data)
        partial.write_bytes(data[:header["section_table_offset"]])
        info = query("info", partial)
        assert info["header"]["segment_recovery"] and info["header"]["debug"] is None and info["warnings"]
        assert query("headers", partial) == header and query("segments", partial) == segments
        code = query("disasm", partial)["instructions"]
        assert code == expected and code[-1]["flow"] == "return", (arch, code)
        signature = query("signature", partial)
        assert signature["recorded"] is None and signature["inferred"]
        pseudo = query("decompile", partial)
        assert pseudo["assembly_to_lines"]
        mapping, = query("map", partial, "--at", str(code[0]["address"]))
        assert mapping["section"].startswith("PT_LOAD[")
        if arch == "aarch64_be":
            assert info["header"]["big_endian"] and code[0]["mnemonic"] == "add"
        for command in ("sections", "symbols", "imports"):
            reject(command, partial)

        if arch == "x86_64":
            project = root / "part.sqlite"
            for stats in ("hits=0 misses=1", "hits=1 misses=0"):
                r = subprocess.run([vra, "info", partial, "--project", project, "--cache-stats", "--json"],
                                   capture_output=True, text=True, check=True)
                assert stats in r.stderr and json.loads(r.stdout) == info

            # Cut through executable bytes, then through the program header table itself.
            cut = mapping["file_offset"] + code[0]["size"]
            partial.write_bytes(data[:cut])
            info2 = query("info", partial)
            assert len(info2["warnings"]) > 1
            fragment = query("disasm", partial, "--start-address", str(code[0]["address"]),
                             "--stop-address", str(code[-1]["address"] + code[-1]["size"]))
            assert len(fragment["instructions"]) == 1 and fragment["next_address"] == code[1]["address"]
            partial.write_bytes(data[:header["program_table_offset"] + 1])
            reject("info", partial)
            # Inconsistent file and memory sizes invalidate a load mapping.
            broken = bytearray(data[:header["section_table_offset"]])
            start, stride = header["program_table_offset"], header["program_record_size"]
            for i in range(header["program_header_count"]):
                p = start + i * stride
                if struct.unpack_from("<I", broken, p)[0] == 1:
                    struct.pack_into("<Q", broken, p + 32, (1 << 64) - 1)
                    break
            partial.write_bytes(broken)
            reject("info", partial)
    print("truncated ELF header, PT_LOAD mappings, partial code, Thumb entry and big-endian A64 data passed")
