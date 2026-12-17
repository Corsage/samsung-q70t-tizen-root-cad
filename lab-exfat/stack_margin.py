#!/usr/bin/env python3
"""How much room is there above exfat_iterate on the kernel stack?

The overflow ends at uniname+1980 = exfat_iterate's entry sp + 464 (see
ADDRESSES-FXZC.md).  exfat_iterate is called by iterate_dir, which the getdents
syscalls call.  If the frames above it total less than 464 bytes, the tail of
the overflow is written past the end of the thread's kernel stack, into
whatever the page allocator put next to it.

    stack_margin.py <uImage>

Everything is read from the image: iterate_dir's frame, and the frame of every
function that calls it.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kernelimage import BASE, KernelImage, branch_target, exported_symbols, mov  # noqa: E402

S_FRAME_SIZE = 72                    # ARM pt_regs, reserved at syscall entry
OVERFLOW_PAST_ITERATE_ENTRY = 464    # uniname + 1980 relative to exfat_iterate's entry sp


def imm12(word):
    rot, imm = (word >> 8) & 0xF, word & 0xFF
    return (imm >> (2 * rot)) | (imm << (32 - 2 * rot)) if rot else imm


def frame_of(image, va):
    """(function start, bytes between entry sp and the body's sp) for the function containing va."""
    for start in range(va, max(BASE, va - 0x600), -4):
        first, second = image.word(start), image.word(start + 4)
        if first == mov(12, 13) and second & 0xFFFF0000 == 0xE92D0000:
            size = 4 * bin(second & 0xFFFF).count("1")
            at = start + 8
            if image.word(at) & 0xFFFFF000 == 0xE24CB000:      # sub fp, ip, #imm
                at += 4
            if image.word(at) & 0xFFFFF000 == 0xE24DD000:      # sub sp, sp, #imm
                size += imm12(image.word(at))
            return start, size
    return None


def call_sites(image, target):
    return [va for va in range(BASE, image.end, 4)
            if image.word(va) & 0x0F000000 == 0x0B000000 and image.word(va) >> 28 == 0xE
            and branch_target(va, image.word(va)) == target]


def main(argv):
    if len(argv) != 2:
        print(__doc__)
        return 2
    image = KernelImage(argv[1])
    syms = exported_symbols(image)
    names = {}
    for name, addr in syms.items():
        names.setdefault(addr, name)

    iterate_dir = syms["iterate_dir"]
    start, f1 = frame_of(image, iterate_dir)
    assert start == iterate_dir, "iterate_dir does not start with an APCS frame"
    print(f"iterate_dir = 0x{iterate_dir:08x}, frame {f1} bytes")

    margins = []
    for site in call_sites(image, iterate_dir):
        found = frame_of(image, site)
        if not found:
            print(f"  called from 0x{site:08x}: enclosing frame not identified")
            continue
        cstart, f0 = found
        room = S_FRAME_SIZE + f0 + f1
        margin = room - OVERFLOW_PAST_ITERATE_ENTRY
        margins.append(margin)
        verdict = f"margin {margin:+d} bytes" if margin >= 0 else f"OVERRUN of {-margin} bytes"
        print(f"  caller 0x{cstart:08x} ({names.get(cstart, 'a getdents syscall')}): "
              f"frame {f0} bytes; pt_regs {S_FRAME_SIZE} + {f0} + {f1} = {room} bytes of room "
              f"above exfat_iterate; the overflow ends {OVERFLOW_PAST_ITERATE_ENTRY} above it "
              f"=> {verdict}")
    if not margins:
        print("no direct caller of iterate_dir found")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
