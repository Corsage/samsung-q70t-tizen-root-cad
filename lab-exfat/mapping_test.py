#!/usr/bin/env python3
"""Confirm the uImage address mapping, then re-check every entry of the
USB-EXPLOIT.md §4 address table against the bytes.

    mapping_test.py <uImage>

Exit 0 when the mapping test passes and the table decodes as documented.

Why this exists: the first FXZC session reported that the table was uniformly
0x40 too low and "corrected" it.  It was not.  The table is right; the session
had read the file without stripping the uImage header.  Two of its tests looked
convincing and prove nothing: "a frame prologue occurs within 0x2000 bytes
before" is true almost anywhere in a 7 MB code image, and "the region has no
function prologues" says nothing about whether one word at one address is a
usable instruction.  So the test below uses something that cannot pass by
accident.

The kernel stores tens of thousands of pointers to its own functions (ops
tables, literal pools).  Under the right mapping they point at the first
instruction of a function; shifted by 0x40 they point 16 instructions in.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kernelimage import (  # noqa: E402
    BASE, HEADER, OP_ADD, OP_SUB, KernelImage, branch_target, dp_imm,
    exported_symbols, is_prologue, ldm, mov, push,
)

# USB-EXPLOIT.md §4, at the addresses as written: (name, VA, words it must decode to)
TABLE = (
    ("call_usermodehelper", 0xC003B87C,
     [mov(12, 13), push([4, 11, 12, 14, 15])]),
    ("v7_coherent_kern_range", 0xC001D808,
     [0xEE103F30]),                                   # mrc p15, 0, r3, c0, c0, 1
    ("copy window", 0xC010F424,
     [mov(2, 4), mov(1, 12), mov(0, 6), 0xE12FFF33]),  # ... ; blx r3
    ("copy-window epilogue", 0xC010F200,
     [mov(0, 5), dp_imm(OP_SUB, 13, 11, 0x28),
      ldm([4, 5, 6, 7, 8, 9, 10, 11, 13, 15])]),
    ("post-copy r1 saver", 0xC04B35D0,
     [0xE5841018, dp_imm(OP_SUB, 13, 11, 0x1C),       # str r1, [r4, #0x18] ; ...
      ldm([4, 5, 6, 7, 11, 13, 15])]),
    ("cache-flush wrapper", 0xC00128EC,
     [dp_imm(OP_ADD, 1, 4, 0x1C), mov(0, 4)]),
    ("schedule_timeout_uninterruptible", 0xC05330E0,
     [mov(12, 13), push([11, 12, 14, 15])]),
    ("UEP verification gate", 0xC01DE028,
     [mov(12, 13), push([4, 5, 6, 7, 8, 9, 10, 11, 12, 14, 15])]),
    ("ldm ip gadget", 0xC05455BC,
     [ldm([2, 3, 4, 7, 8, 9, 10, 13, 14, 15], base=12)]),
)
UEP_GATE_STRINGS = (
    b"inode is null",
    b"Can't read ELF identification number",
    b"verifying signature failed",
)


def pointer_test(data):
    """(pointers into the image, how many open a function under each mapping)."""
    words = struct.unpack_from("<%dI" % (len(data) // 4), data, 0)
    end = BASE + len(data) - HEADER
    total = stripped = shifted = 0
    for value in words:
        if BASE <= value < end and not value & 3:
            total += 1
            f_stripped = value - BASE + HEADER    # header stripped: the real VA
            f_shifted = value - BASE              # header left in: the +0x40 label
            stripped += f_stripped + 4 <= len(data) and is_prologue(words[f_stripped // 4])
            shifted += 0 <= f_shifted and f_shifted + 4 <= len(data) \
                and is_prologue(words[f_shifted // 4])
    return total, stripped, shifted


def verify(image):
    """[(passed, label, detail)] for the mapping and for the whole §4 table."""
    results = []
    consistent = image.load == image.entry and image.entry & 0xFFFF == 0x8000
    results.append((consistent, "uImage header: entry == load == 0x%x (entry is the "
                   "first payload byte, so file 0x40 = stext = VA 0x%08x)"
                   % (image.entry, BASE), image.name))

    total, stripped, shifted = pointer_test(image.data)
    results.append((stripped >= 4 * shifted and stripped >= 10000,
                    "pointer test: pointers into the image that open a function",
                    f"{stripped} with the header stripped vs {shifted} with it left "
                    f"in, of {total}"))

    for name, va, expected in TABLE:
        actual = image.words(va, len(expected))
        results.append((actual == expected, f"§4 0x{va:08x} {name}",
                        " ".join(f"{w:08x}" for w in actual)))

    got = image.words(0xC020B120, 2) + [image.word(0xC020B12C)]
    want = [push([0, 4, 14]), dp_imm(OP_SUB, 2, 2, 4) | 1 << 20, 0xE210C003]
    results.append((got == want, "§4 0xc020b120 memcpy",
                    " ".join(f"{w:08x}" for w in got[:2]) + f" (+0xc) {got[2]:08x}"))

    at = 0xC00128F4                                    # flush wrapper: bl v7_coherent_kern_range
    target = branch_target(at, image.word(at))
    passed = image.word(at) & 0x0F000000 == 0x0B000000 and target == 0xC001D808
    results.append((passed, "§4 flush wrapper calls v7_coherent_kern_range",
                    f"0x{target:08x}"))

    at = 0xC010F444                                    # copy window: bne <its epilogue>
    word = image.word(at)
    target = branch_target(at, word)
    passed = word >> 28 == 0x1 and word & 0x0F000000 == 0x0A000000 and target == 0xC010F200
    results.append((passed, "§4 copy window branches to its epilogue", f"0x{target:08x}"))

    found = sum(image.data.find(s) >= 0 for s in UEP_GATE_STRINGS)
    results.append((found == len(UEP_GATE_STRINGS), "§4 UEP gate identifying strings",
                    f"{found}/{len(UEP_GATE_STRINGS)}"))

    hits = image.find(bytes.fromhex("9ce79ce8"))
    results.append((hits == [0xC05455BC], "§4 gadget word 0xe89ce79c is unique in the image",
                    ", ".join(f"0x{h:08x}" for h in hits)))

    # A fourth, independent confirmation of the mapping: the kernel's export table.
    symbols = exported_symbols(image)
    results.append((len(symbols) >= 1000, "kernel export table {value, name} records",
                    str(len(symbols))))
    for name, va in (("call_usermodehelper", 0xC003B87C), ("memcpy", 0xC020B120),
                     ("v7_coherent_kern_range", 0xC001D808),
                     ("schedule_timeout_uninterruptible", 0xC05330E0)):
        got = symbols.get(name)
        results.append((got == va, f"§4 {name} agrees with the export table",
                        f"0x{got:08x}" if got else "absent"))
    return results


def main(argv):
    if len(argv) == 4 and argv[2] == "--symbol":
        image = KernelImage(argv[1])
        symbols = exported_symbols(image)
        name = argv[3]
        print("0x%08x" % symbols[name] if name in symbols else f"{name}: not exported")
        return 0 if name in symbols else 1
    if len(argv) != 2:
        print(__doc__ + """
    mapping_test.py <uImage> --symbol <name>     address of an exported kernel symbol
""")
        return 2
    image = KernelImage(argv[1])
    print(f"=== {os.path.basename(argv[1])}: {image.name!r}, size 0x{image.size:x}, "
          f"load 0x{image.load:08x}, entry 0x{image.entry:08x} ===")
    ok = True
    for passed, label, detail in verify(image):
        print(f"  {'ok  ' if passed else 'FAIL'} {label:62s} [{detail}]")
        ok &= passed
    print("\n=== %s ===" % ("MAPPING AND TABLE VERIFIED" if ok else "FAILURES ABOVE"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
