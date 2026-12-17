#!/usr/bin/env python3
"""The exFAT kernel module (ELF32 little-endian, relocatable), read by symbol.

`exfat_core.ko` is unstripped, so the driver's behaviour can be taken straight
from its bytes under symbol names.  Relocations are resolved as well, which is
how calls through the filesystem's function table get followed: the vulnerable
function has no direct caller at all, only a `.data` slot the table holds.

Parsing is stdlib only.  The command line needs ``capstone`` to disassemble:

    komodule.py exfat_core.ko ffsReadDir --start 0x580 --count 16
    komodule.py exfat_core.ko exfat_get_uni_name_from_ext_entry --xrefs
"""
import struct
import sys

SHT_SYMTAB, SHT_RELA, SHT_REL, SHT_NOBITS = 2, 4, 9, 8
STT_FUNC = 2


class KernelModule:
    def __init__(self, path):
        with open(path, "rb") as handle:
            self.data = handle.read()
        data = self.data
        shoff, = struct.unpack_from("<I", data, 0x20)
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x2E)
        self.sections = []
        for index in range(shnum):
            fields = struct.unpack_from("<IIIIIIIIII", data, shoff + index * shentsize)
            section = dict(zip(
                ("name_off", "type", "flags", "addr", "offset", "size", "link",
                 "info", "align", "entsize"), fields))
            section["index"] = index
            self.sections.append(section)
        names = self.sections[shstrndx]
        for section in self.sections:
            section["name"] = self._cstr(names["offset"], section["name_off"])
        self._symbols()
        self._relocations()

    def _cstr(self, base, offset):
        end = self.data.index(b"\0", base + offset)
        return self.data[base + offset:end].decode(errors="replace")

    def _symbols(self):
        self.symbols = {}
        for table in self.sections:
            if table["type"] != SHT_SYMTAB:
                continue
            strings = self.sections[table["link"]]
            for index in range(table["size"] // table["entsize"]):
                at = table["offset"] + index * table["entsize"]
                name_off, value, size, info, _other, shndx = struct.unpack_from(
                    "<IIIBBH", self.data, at)
                name = self._cstr(strings["offset"], name_off)
                if name and info & 0xF == STT_FUNC:
                    self.symbols.setdefault(name, (value, size, shndx))

    def _relocations(self):
        self.relocs = {}
        for section in self.sections:
            if section["type"] not in (SHT_RELA, SHT_REL):
                continue
            step = 12 if section["type"] == SHT_RELA else 8
            for index in range(section["size"] // step):
                r_offset, r_info = struct.unpack_from(
                    "<II", self.data, section["offset"] + index * step)
                symbol_index = r_info >> 8
                self.relocs[(section["info"], r_offset)] = (symbol_index, r_info & 0xFF)

    def _symbol_name(self, index):
        """Relocation symbol indexes refer to the full symtab (data symbols too)."""
        for table in self.sections:
            if table["type"] != SHT_SYMTAB:
                continue
            strings = self.sections[table["link"]]
            at = table["offset"] + index * table["entsize"]
            name_off, = struct.unpack_from("<I", self.data, at)
            return self._cstr(strings["offset"], name_off)
        return ""

    def symbol(self, name):
        """(value, size, section index) of a function symbol."""
        return self.symbols[name]

    def file_offset(self, symbol, delta=0):
        value, _size, shndx = self.symbol(symbol)
        section = self.sections[shndx]
        return section["offset"] + value + delta

    def word(self, symbol, delta=0):
        """Raw little-endian word at ``symbol + delta``."""
        return struct.unpack_from("<I", self.data, self.file_offset(symbol, delta))[0]

    def words(self, symbol, delta=0, count=1):
        return list(struct.unpack_from("<%dI" % count, self.data,
                                       self.file_offset(symbol, delta)))

    def references(self, name):
        """Where other sections refer to ``name``: (section, offset, reloc type)."""
        found = []
        for (shndx, offset), (symbol_index, rtype) in self.relocs.items():
            if self._symbol_name(symbol_index) == name:
                found.append((self.sections[shndx]["name"], offset, rtype))
        return found

    def disassemble(self, symbol, start=0, count=None):
        """Capstone instructions for ``symbol + start``."""
        from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM   # optional dependency
        value, size, _shndx = self.symbol(symbol)
        start = start or 0
        count = min((size - start) // 4 if count is None else count, (size - start) // 4)
        code = self.data[self.file_offset(symbol, start):][:4 * count]
        return list(Cs(CS_ARCH_ARM, CS_MODE_ARM).disasm(code, value + start))


def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 2
    module = KernelModule(argv[1])
    name = argv[2]
    if name not in module.symbols:
        for candidate in sorted(n for n in module.symbols if name.lower() in n.lower()):
            value, size, _shndx = module.symbols[candidate]
            print(f"{candidate:50s} value=0x{value:x} size={size}")
        return 1
    value, size, shndx = module.symbol(name)
    section = module.sections[shndx]["name"]
    print(f"# {name}  section={section} value=0x{value:x} size={size}")
    if "--xrefs" in argv:
        for where, offset, rtype in module.references(name):
            print(f"  referenced from {where} offset 0x{offset:x} reloc type {rtype}")
        return 0
    start = _option(argv, "--start")
    count = _option(argv, "--count")
    for ins in module.disassemble(name, start=start, count=count):
        print(f"0x{ins.address:05x}  {ins.bytes.hex()}  {ins.mnemonic:8s} {ins.op_str}")
    return 0


def _option(argv, flag):
    if flag in argv:
        return int(argv[argv.index(flag) + 1], 0)
    return None


if __name__ == "__main__":
    sys.exit(main(sys.argv))
