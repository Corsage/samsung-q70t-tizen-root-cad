#!/usr/bin/env python3
"""Disassemble a virtual-address range of the kernel image.

    kdis.py <uImage> 0xc010f424 0xc010f448

Addresses are true virtual addresses (kernelimage.py explains the mapping).
Needs capstone.  Capstone stops at the first word it cannot decode, so a range
that ends early is a hint that the bytes are not instructions; confirm raw
words with kernelimage.KernelImage.word() before quoting any hex from a listing.
"""
import os
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kernelimage import KernelImage  # noqa: E402


def disassemble(image, start, end):
    code = image.data[image.offset(start):image.offset(end)]
    return list(Cs(CS_ARCH_ARM, CS_MODE_ARM).disasm(code, start))


def main(argv):
    if len(argv) != 4:
        print(__doc__)
        return 2
    image = KernelImage(argv[1])
    start, end = int(argv[2], 16), int(argv[3], 16)
    for ins in disassemble(image, start, end):
        note = ""
        if ins.mnemonic.startswith("b") and ins.op_str.startswith("#"):
            note = f"    -> 0x{int(ins.op_str[1:], 16):08x}"
        print(f"0x{ins.address:08x}  {ins.bytes.hex()}  {ins.mnemonic:8s} {ins.op_str}{note}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
