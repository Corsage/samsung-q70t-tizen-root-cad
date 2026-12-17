#!/usr/bin/env python3
"""The decrypted kernel uImage, with the one address mapping that is right.

The artifact is a u-boot legacy image: a 64-byte header followed by the kernel
`Image`.  The Image's first byte is ``stext``, linked at 0xc0008000, so

    file offset = 0x40 + (VA - 0xc0008000)

Two independent facts pin this.  The header's load and entry fields are both
0x80008000, so the entry point is the first payload byte; and of the pointers
the kernel stores into its own image, 16,127 land on function prologues under
this mapping against 1,080 if the header is left in (``mapping_test.py``).

An earlier revision of this lab read the file at ``VA - 0xc0008000`` with no
header adjustment, while believing it had applied one.  That reports every
address 0x40 above its true value, and it is how USB-EXPLOIT.md's correct
address table came to be "corrected".  Do not reintroduce it: go through
``KernelImage`` and never index the file by address.

Stdlib only.
"""
import struct

HEADER = 0x40
BASE = 0xC0008000
UIMAGE_MAGIC = 0x27051956

# ARM data-processing opcodes (immediate and register forms)
OP_AND, OP_SUB, OP_ADD, OP_MOV = 0x0, 0x2, 0x4, 0xD


def rotated_immediate(value):
    """The (rotate, imm8) pair that encodes ``value`` as an ARM immediate, or None."""
    for rot in range(16):
        shifted = value if rot == 0 else (
            (value << (2 * rot)) | (value >> (32 - 2 * rot))
        ) & 0xFFFFFFFF
        if shifted < 0x100:
            return rot, shifted
    return None


def dp_imm(op, rd, rn, imm, cond=0xE):
    """`<op><cond> rd, rn, #imm`."""
    pair = rotated_immediate(imm)
    if pair is None:
        raise ValueError(f"0x{imm:x} is not an ARM rotated immediate")
    rot, imm8 = pair
    return cond << 28 | 1 << 25 | op << 21 | rn << 16 | rd << 12 | rot << 8 | imm8


def dp_reg(op, rd, rn, rm, cond=0xE):
    """`<op><cond> rd, rn, rm` (no shift)."""
    return cond << 28 | op << 21 | rn << 16 | rd << 12 | rm


def mov(rd, rm):
    return dp_reg(OP_MOV, rd, 0, rm)


def branch(at, target, cond=0xE, link=False):
    """`b<cond>` (or ``bl``) located at ``at``, going to ``target``."""
    imm24 = ((target - (at + 8)) >> 2) & 0xFFFFFF
    return cond << 28 | 0x0A000000 | (link << 24) | imm24


def branch_target(at, word):
    """Where the ``b``/``bl``/``blx <label>`` word at ``at`` goes (ignores condition)."""
    imm24 = word & 0xFFFFFF
    if imm24 & 0x800000:
        imm24 -= 1 << 24
    if (word >> 28) == 0xF:                      # BLX <label>: imm24:'H' halfwords
        halfwords = (imm24 << 1) | ((word >> 24) & 1)
        return ((at + 8) & ~3) + (halfwords << 1)
    return at + 8 + (imm24 << 2)


def ldm(regs, base=13, p=0, u=1, w=0, load=1, cond=0xE):
    """LDM/STM.  Defaults give `ldm <base>, {regs}` (increment after, no writeback)."""
    reglist = 0
    for reg in regs:
        reglist |= 1 << reg
    return (cond << 28 | 1 << 27 | p << 24 | u << 23 | w << 21 | load << 20
            | base << 16 | reglist)


def push(regs):
    """`push {regs}` == `stmdb sp!, {regs}`."""
    return ldm(regs, base=13, p=1, u=0, w=1, load=0)


def is_prologue(word):
    """A plausible first instruction of an ARM function."""
    if word == mov(12, 13):                                   # mov ip, sp   (APCS frame)
        return True
    if (word & 0xFFFF0000) == (push([14]) & 0xFFFF0000) and word & 1 << 14:
        return True                                           # push {.., lr}
    if (word & 0xFFFFF000) == dp_imm(OP_SUB, 13, 13, 1) & 0xFFFFF000 and word & 0xFFF:
        return True                                           # sub sp, sp, #imm
    return False


def words_of(data):
    """The image's payload as a tuple of words (index 0 == VA BASE)."""
    return struct.unpack_from("<%dI" % ((len(data) - HEADER) // 4), data, HEADER)


def exported_symbols(image):
    """name -> address, for every `{value, name}` record of the kernel's export table.

    The kernel has no ELF symbol table, but it exports symbols to modules: each
    is an 8-byte record holding the function's address and a pointer to its
    name.  That table is data inside the image, so it is a symbol source that
    needs no disassembly.  (USB-EXPLOIT.md found its addresses this way.)
    """
    words = words_of(image.data)
    data = image.data
    symbols = {}
    for index in range(1, len(words)):
        name_va = words[index]
        if not BASE <= name_va < image.end:
            continue                       # names are packed strings: any byte alignment
        value = words[index - 1]
        if not BASE <= value < image.end or value & 3:
            continue
        offset = image.offset(name_va)
        if offset == 0 or data[offset - 1] != 0:
            continue                                       # not the start of a C string
        end = data.find(b"\0", offset, offset + 80)
        if end < 0:
            continue
        name = data[offset:end]
        if not name or not all(_is_identifier_byte(c) for c in name):
            continue
        symbols.setdefault(name.decode(), value)
    return symbols


def _is_identifier_byte(c):
    return 65 <= c <= 90 or 97 <= c <= 122 or 48 <= c <= 57 or c in (0x5F, 0x24)


class KernelImage:
    def __init__(self, path):
        with open(path, "rb") as handle:
            self.data = handle.read()
        magic = self.header_field(0)
        if magic != UIMAGE_MAGIC:
            raise ValueError(f"{path}: not a uImage (magic 0x{magic:08x})")
        self.size = self.header_field(0x0C)
        self.load = self.header_field(0x10)
        self.entry = self.header_field(0x14)
        self.name = self.data[0x23:HEADER].split(b"\0", 1)[0].decode(errors="replace")
        self.end = BASE + len(self.data) - HEADER

    def header_field(self, offset):
        return struct.unpack_from(">I", self.data, offset)[0]  # header is big-endian

    @staticmethod
    def offset(va):
        return HEADER + va - BASE

    def contains(self, va, size=4):
        offset = self.offset(va)
        return 0 <= offset and offset + size <= len(self.data)

    def word(self, va):
        return struct.unpack_from("<I", self.data, self.offset(va))[0]

    def words(self, va, count):
        return list(struct.unpack_from("<%dI" % count, self.data, self.offset(va)))

    def prologue(self, va):
        return is_prologue(self.word(va))

    def find(self, pattern):
        """Every VA at which ``pattern`` occurs."""
        hits, start = [], 0
        while True:
            offset = self.data.find(pattern, start)
            if offset < 0:
                return hits
            hits.append(BASE + offset - HEADER)
            start = offset + 1
