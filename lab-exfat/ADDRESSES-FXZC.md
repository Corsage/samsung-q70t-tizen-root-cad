# Verified constants — QN65Q70TAFXZC, T-NKMAKUC-2743.0

Offline analysis of artifacts recovered **from this TV** by this TV. Every claim
is marked **VERIFIED** (reproducible from the artifacts) or **VOID** (retracted,
with the reason recorded so it is not rebuilt).

| Artifact | SHA-256 |
|---|---|
| `uImage` (decrypted kernel), 7,041,280 B | `72b2673e1e7b200cd3640a929e52609548e6e2e36e6d09923589d9cc6cf56453` |
| `exfat_core.ko`, 65,198 B | `9905f0dd05deac7431b4e004288e9960ad6150a1f0959ea0506cc20ccc763d48` |

Method: TEE decrypt via `tools/tee-client` (§5.2 of `FINDINGS-FXZC.md`), then
capstone ARM disassembly and a zero-fill census.

---

# 1. VERIFIED — the +0x40 erratum

`USB-EXPLOIT.md` §4 maps symbols as `VA - 0xc0008000`, but the decrypted
`uImage` carries a 64-byte u-boot header, so `file_offset = 0x40 + (VA - 0xc0008000)`.
Doc 04 warns about this trap; §4's table is what fell into it.

Each address was confirmed **three ways**: it lands inside a real ARM function
(a `mov ip,sp ; push {...}` prologue in the preceding `0x2000` bytes), it decodes
to the instruction sequence the doc describes, and the doc's unshifted value
does *not*.

| Symbol | §4 says | **Actual** | Evidence |
|---|---|---|---|
| copy window | `0xc010f424` | **`0xc010f464`** | `mov r2,r4; mov r1,ip; mov r0,r6; blx r3`; func `0xc010f008` |
| `memcpy` | `0xc020b120` | **`0xc020b160`** | dual-pointer align; func `0xc020a50c` |
| `v7_coherent_kern_range` | `0xc001d808` | **`0xc001d848`** | `mrc CTR` → `mcr c7,c11,1` (DCCIMVAC) loop; func `0xc001d600` |
| `call_usermodehelper` | `0xc003b87c` | **`0xc003b8bc`** | function entry itself |
| post-copy saver | `0xc04b35d0` | **`0xc04b3610`** | `str r1,[r4,#0x18]; sub sp,fp,#0x1c; ldm`; func `0xc04b35a4` |
| flush wrapper | `0xc00128ec` | **`0xc001292c`** | `add r1,r4,#0x1c; bl 0xc001d848`; func `0xc00128c8` |
| UEP gate | `0xc01de028` | `0xc01de048` | shift only — do **not** patch (boot loops) |

---

# 2. VERIFIED — the cave

Zero-fill census of the whole image. Exactly one region is large enough to hold
a copied block:

```
zero 0xc0008398..0xc0009040   3240 bytes   ← the cave
zero 0xc000802c..0xc0008040     20 bytes   too small
zero 0xc0008338..0xc0008340      8 bytes   too small
zero 0xc000940c..0xc0009410      4 bytes
zero 0xc0009690..0xc00096a0     16 bytes
```

3240 bytes matches the write-up's own "3240 zero bytes" exactly. The doc places
the cave at `0xc0008358`; measured is `0xc0008398` — `+0x40`, consistent with §1.

**`CAVE = 0xc0008398`, length 3240.**

Caveat: the cave ends at `0xc0009040`, which is also the prologue site of real
functions — writing past it corrupts live code.

---

# 3. VERIFIED — the overflow primitive

`exfat_get_uni_name_from_ext_entry` @ module `0x1bc4`, straight from the bytes:

```
0x1bfc  ldrb r5, [r0, #1]               ; secondary_count, FROM MEDIA, unvalidated
0x1c4c  mla  r5, r3(#0x1e), r5, r4      ; end = dest + 30*n
0x1c50  sub  r5, r5, #0x1e              ; end = dest + 30*(n-1)
0x1c6c  mov  r3, r4                     ; each element restarts at dest
0x1c78  ldrh r2, [r1, #2]!              ; UTF-16 unit, RAW (no transcode)
0x1c7c  cmp  r2, #0
0x1c80  strh r2, [r3], #2               ; unbounded store
0x1c84  beq  #0x1c94                    ; NUL ends THIS element
0x1c88  cmp  r3, r4 ; bne               ; else run to end
0x1c90  strh r8, [r4]                   ; NUL at element end
```

`num_ext = 67` ⇒ 66 iterations ⇒ **1980 bytes** written. Reproduced three
independent ways: the module's own `mla`/`sub`, `simloop.py`, and arithmetic.
`num_ext >= 19` arms it. **`num_ext = 70` boot-looped the reference TV** — 67 is
the field-validated value, not a range.

Two constraints worth recording:

- the copy leg is **raw 16-bit** (`ldrh`/`strh`), so arbitrary 16-bit units
  survive *this* function;
- but every element **stops at its first NUL**, so the overflowed stream is not
  free-form: any payload word with a zero half truncates the element.

## Entry-set checksum (required)

`calc_checksum_1byte` @ module `0x2d44`:

```
0x2d68  lsr  r3, r0, #1
0x2d6c  orr  r0, r3, r0, lsl #7   ; rotate-right 1
0x2d74  uxtab r0, r2, r0          ; + byte
0x2d78  uxtb r0, r0               ; 8-bit
```

An entry set without a matching checksum is rejected before the vulnerable path
runs. `exfatgen.py` implements this rotation.

---

# 4. VOID — the ROP chain, gadget, `ip`, `DEST`, `FAKE_SP`

**Retracted: the write-up's `ldm ip` gadget does not exist in this kernel.**

The doc's gadget word `e8 9c e7 9c` (little-endian `0x9ce7 0x9ce8`) decodes in
capstone as `ldm ip, {r2,r3,r4,r7,r8,sb,sl,sp,lr,pc}` — matching the doc's
register list exactly. But its context is a font / code-point table:

```
0xc05455e0: da9cd99c dc9cdb9c de9cdd9c e09cdf9c e29ce19c e49ce39c e69ce59c e89ce79c
```

i.e. an ascending run of UTF-16 units `0x9cda, 0x9cd9, 0x9cdc, 0x9cdb, … 0x9ce6,
0x9ce5, 0x9ce8, 0x9ce7`. Tests on `0xc0544000..0xc0546000`:

| Test | Result |
|---|---|
| ARM function prologues in the region | **0** |
| `cond == AL` in region vs known code region | **153/2048** vs **221/256** |
| LDM-from-`ip` encodings in whole image | 31,228 — nearly all ordinary epilogues |
| LDM-from-`ip`, inside a real function, loading `r2,r3,pc` | **0** |
| Any LDM-from-`ip` loading `r2,r3` and in-code | **0** |

A full-image scan for the one gadget the chain requires — an `ldm` from an
attacker-influenced base (`ip`/`r12`), living in real code, loading `r2` and `r3`
(the `memcpy` argument registers) and `pc` — returns **nothing**. Every match
sits in the same glyph table with no frame.

Consequently:
- the gadget is an artifact of decoding data as instructions;
- `ip = DEST + 1420` rests on the doc's blob-injection offset, whose only
  justification was that gadget;
- `DEST`, `FAKE_SP`, `SAVE_IP` were derived from doc offsets **plus** that
  gadget, so they are unverified;
- every injection layout previously derived in this analysis is void.

**Do not rebuild on these.** The `DEST = 0xc0008418` figure and the
`r2,r3,r4,…` slot ordering are not results — they came from decoding the glyph
table.

### Why the misread was seductive

`0x9ce7 0x9ce8` is a legitimate `ldm ip,{...}` encoding, and a run of CJK code
points naturally yields small, dense register lists that matched the doc's list
exactly. A cross-check against the doc's §5.1 slot table *disagreed* (that table
is `r4,r5,r6,…` — the post-copy saver's frame); that contradiction should have
been treated as fatal rather than reconciled.

### The lesson

**Check that a named gadget exists as code, inside a function, before building
anything on it.** Address, decode and context are three separate checks; this
analysis initially performed only the second.

---

# 5. What would unblock this

1. **`cave-nikem.bin`** (or `simloop.py`) from the upstream author. The reference
   blob *contains* the real gadget; one comparison settles gadget, `ip`, `DEST`
   and `FAKE_SP` together. Fastest path by far.
2. **A boot-time log** from a matching set where the published image ran — the
   faulting `pc`/`sp` would pin the frame directly.
3. Otherwise the ROP route is not reproducible from published material, and the
   verified primitive (§3) needs a **different pivot designed against this
   kernel**, rather than transcribed from the write-up.

---

# 6. Reproducing the checks

```
pip install capstone==5.0.7
python3 lab-exfat/simloop.py      # asserts span(67) == 1980
python3 lab-exfat/exfatgen.py     # builds a checksum-valid exFAT image
```

The check that falsified §4:

```python
def infunc(va):                     # real code = a frame prologue within 0x2000 before
    for a in range(va, max(0xc0008000, va-0x2000), -4):
        if w(a) == 0xe1a0c00d and (w(a+4) & 0xffff0000) == 0xe92d0000:
            return a
    return None

for va in range(0xc0008000, 0xc0008000+len(d)-4, 4):
    v = w(va)
    if (v & 0x0e000000) == 0x08000000 and (v & 0x00100000):   # LDM
        rl = v & 0xffff
        if (rl>>2)&1 and (rl>>3)&1 and (rl>>15)&1 and ((v>>16)&0xf) == 0xc:  # r2,r3,pc from ip
            if infunc(va):
                print(hex(va))        # prints nothing
```
