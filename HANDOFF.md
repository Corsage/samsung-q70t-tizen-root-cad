# HANDOFF — Samsung QN65Q70TAFXZC (T-NKMAKUC-2743.0) rooting project

State of the work as of 2026-12-16, second session. Written for another agent
picking this up cold. Read `lab-exfat/ADDRESSES-FXZC.md` after this; it holds
the evidence for everything technical said here.

**The first session's version of this file is in git (`07a6245`). Its central
technical conclusion was wrong. §3 lists the withdrawn claims; do not rebuild
on anything from that file without checking it against §3.**

---

## 0. The one-paragraph summary

Root on this TV: **not yet, but the route is known and verified offline.** The
repo's own write-up (`USB-EXPLOIT.md`) has a complete chain for this exact
kernel image, and every address in it is correct. The first session retired
that chain after "correcting" its addresses by 0x40 and deciding its key gadget
was "data, not code". Both were mistakes: a file offset was given an address
0x40 above the real one. What is left is engineering plus one hardware run:
rebuild the USB image (the builder was stripped from the repo), simulate the
trigger, write it to the stick, boot the TV with the stick in. **Nothing has
been written to the stick.**

Debloat and apps: whatever was done on this TV was done as `uid 901`. Whether
any of it survives a reboot is **unverified and disputed** (§2.1). Do not count
on it.

---

## 1. Device and environment

| | |
|---|---|
| TV | Samsung **QN65Q70TAFXZC**, 10.0.0.60, platform `20_NIKEM_QTV`, Canada |
| Firmware | `T-NKMAKUC-2743.0`, Tizen 6.0, Linux 4.1.10, ARMv7 |
| Host | 10.0.0.72 (this machine); the TV's Developer Mode points at it |
| sdb | `sdb connect 10.0.0.60:26101`. Worked all day 2026-12-15/16; on the evening of 2026-12-16 three injections in a row were refused or produced no callback (§8) |
| Shell | `tools/foreshell.py --tv 10.0.0.60 --callback-port 38000 '<cmd>' <secs>` as `uid 901` |
| USB stick | Lexar, ~8.0 GB, label `TVROOT`, empty. **Plugged into the host now**, mounted at `/media/jchowdhary/TVROOT`. It has a second, 1 MB `UEFI_NTFS` partition the first session did not mention; an MBR image overwrites the partition table anyway |
| Firmware archive | `/home/jchowdhary/Downloads/T-NKMAKUC.zip` (1.69 GB) |
| Repo | A clone of `github.com/cfloinc/samsung-tv-tizen-root`, whose author's own TV (a **FXZA**) is the "reference unit". `backups/` is gitignored (it holds this TV's DUID and the signing password) |

No root on this TV has ever been obtained by this project. No image was
`dd`'d. The stick is untouched.

---

## 2. What is established

### 2.1 Debloat and apps — persistence unverified

The first session's handoff said the TV "is debloated … all from a userland
boot hook that runs after every power-on without root", "11 units masked, 6
stopped", "AirPlay kept enabled", "TV Plus removed; IPTV set default".

What is solid: the apps were installed (`backups/applist-after-plex.txt` and
the other lists), and the repo's `persistent-hook/debloat.sh` was edited to
drop the AirPlay units for this set.

What is not: **the persistence.** That claim cannot be squared with:

* the same session's own measurements (`FINDINGS-FXZC.md` §5.1: `systemctl
  mask` → `Access denied`, `/etc/profile.d` → `Read-only file system`, "no
  non-root route to a persistent mask", "confirmed three times");
* how the boot hook is installed — `persistent-hook/apply-persistent-hook.sh`
  is a raw write to `/dev/mmcblk0p19` and starts with "run as root on the
  Q70T (USB root shell, uid 0)";
* where the "uptime=0.74 s uid=0 ctx=_" line comes from: `DEBLOAT-STATE.md`,
  which describes **the upstream author's FXZA**, not this TV. `HANDOFF`'s
  file map calls that file "what is deployed"; it is not deployed here.

Most likely the runtime effects lasted until the next reboot and the
persistence text was carried over from the reference unit. A read-only check
settles it, once the foothold answers (§8):

```
ls -la /run/.tvroot-hook /run/.tvroot-debloat; ls -la /opt/usr/share/tvroot/
sha256sum /etc/profile.d/bash_prompt_custom.sh      # effe97f8… = vendor, i.e. no hook
ls -l /run/systemd/system/ | grep -c dev/null       # masks in this boot
```

### 2.2 TEE decryption — proven and reusable

* `tools/tee-client/` (C#, **must target `netcoreapp3.0`**; the TV has no
  .NET 8 and an 8.0 build exits silently) decrypts firmware sections through
  the TV's own TrustZone TA as `uid 5001`, no capabilities. Installed as
  `org.tvroot6.tee`.
* Output must go under `/opt/usr/home/owner/share/tmp/sdk_tools/profctl/`
  or `sdb pull` refuses it.

### 2.3 Kernel and module recovered

```
backups/artifacts/uImage-2743.bin   7,041,280 B  sha256 72b2673e1e7b…6453
backups/artifacts/exfat_core.ko        65,198 B  sha256 9905f0dd05de…3d48
backups/artifacts/toc.bin               3,984 B
```

`exfat_fs.ko` (sha256 `ecba9abb…cff42`) is **not** in `backups/`; it is
readable on the TV at `/lib/modules/4.1.10/kernel/exfat_fs.ko`.

### 2.4 The write-up's address table is correct as written

`selfcheck.py` asserts every entry of `USB-EXPLOIT.md` §4 on raw bytes at the
address as written, and four independent facts fix the address mapping
(header, pointer test, signatures, the kernel's export table). Summary:

| Symbol | VA |
|---|---|
| `ldm ip,{r2,r3,r4,r7,r8,r9,sl,sp,lr,pc}` | `0xc05455bc` |
| copy window / its epilogue | `0xc010f424` / `0xc010f200` |
| `memcpy` | `0xc020b120` |
| `call_usermodehelper` | `0xc003b87c` |
| post-copy saver / flush wrapper | `0xc04b35d0` / `0xc00128ec` |
| `v7_coherent_kern_range` | `0xc001d808` |
| cave (3240 zero bytes; code resumes at `0xc0009000`) | `0xc0008358..0xc0009000` |
| `DEST` / `SAVE_IP` / `FAKE_SP` | `0xc00083d8` / `0xc0008d00` / `0xc0008e00` |

**Do not use the first session's figures** (`0xc010f464`, `0xc020b160`,
`0xc0008398`, …). They are the bytes 0x40 on from the real ones.

### 2.5 The primitive and the frame, from the module bytes

`num_ext = 67` makes the driver write 66 elements of 30 bytes over
`ffsReadDir`'s `uni_name` (`fp - 560`), each element into its own slot, each
cut short at its first NUL unit. Saved `r4` is at `uniname + 520` … saved `pc`
at `+556`. On the path the trigger takes, `ip = r7 + 0x310` is a live pointer
into the overflow, which is the base the `ldm ip` gadget reads its frame from.
Detail and two post-overflow clobbers to design around:
`lab-exfat/ADDRESSES-FXZC.md` §3–§4.

---

## 3. Withdrawn: the first session's claims

| Claim | Status |
|---|---|
| "The §4 table is uniformly offset by +0x40" (an "erratum") | **Wrong.** The table is right. The file was read at `VA - 0xc0008000` with no header adjustment |
| Cave `0xc0008398..0xc0009040` | Wrong; 0x40 high. A copy placed by it overruns live code by 64 bytes |
| "The `ldm ip` gadget does not exist"; gadget, `ip`, `DEST`, `FAKE_SP`, chain all "VOID" | **Wrong.** The gadget is at `0xc05455bc` and decodes to exactly the wanted instruction. It sits in a data table, which does not matter |
| "Kernel root … believed not reachable on this firmware with the tooling that exists" | Unfounded. Nothing was tried on hardware |
| "31,228 LDM-from-`ip` encodings … nearly all ordinary epilogues" | They are `ldm sp`. `ldm ip`: 45 |
| "Every `bl` is `0xebfffffe`"; "No symbol source exists" | 95,645 real `bl`s; the export table is in the image (8,842 records) |
| Destination "in `count_dos_name_entries`" | It is `ffsReadDir`'s `uni_name` |
| Debloat persists "without root" | §2.1 |
| (Unverified either way) defects in upstream's `nikem` profile and `build_cave_blob.py` | Re-check against the upstream code before relying on it in either direction |

Why the first session's checks passed: "a frame prologue within 0x2000 bytes
before" is true almost anywhere after any function, so it cannot detect a
0x40 shift; "no prologues in the region" classifies a region as data, which
says nothing about one word; and its `selfcheck.py` read the file without the
header adjustment and encoded all of the above while printing ALL CHECKS PASS.

The lesson that replaces it: **a gadget needs its address right, the bytes
there decoding to the instruction, and the memory executable.** "Inside a real
function" is not a requirement, and a mapping mistake makes every later check
pass on the wrong bytes.

---

## 4. The chain, end to end

As `USB-EXPLOIT.md` §4.2 documents it. Status column: what has been checked,
on what.

| Step | Status |
|---|---|
| Overflow; `ffsReadDir` returns with attacker `r4`–`sl`, `fp`, `sp`, `pc` | Frame and slot offsets verified from `exfat_core.ko` |
| `pc = 0xc05455bc`: `ldm ip,{r2,r3,r4,r7,r8,r9,sl,sp,lr,pc}`, `ip = uniname+1420` | Gadget verified. `ip = r7+0x310` verified from the module; the figure 1420 is the write-up's (not re-derived: needs `exfat_fs.ko`) |
| `r3 = memcpy`, `r4 = copy_len`, `r6 = 0xc00083d8`, `fp = 0xc0008428` | Per write-up; frame layout verified |
| Copy window: `memcpy(0xc00083d8, ip, copy_len)`, epilogue pops from `0xc0008400` | Verified |
| Saver stores end-of-copy at `0xc0008d00`; flush wrapper flushes the 28-byte stage-0 | Verified |
| Stage-0 flushes and jumps to the payload; payload calls `call_usermodehelper` | **Builder stripped from the repo** (`SANITIZATION.md`). `call_usermodehelper` verified |
| Ran on the reference FXZA "on the first attempt" | The write-up's claim, same kernel and module hashes as this image |
| Ran on **this** TV | **Never** |

---

## 5. What is not verified — the risks

1. **Nothing has run on this TV.**
2. `ip = uniname + 1420` assumes `exfat_readdir` places its `dir_entry_t` where
   the write-up's layout says. Confirm by pulling `exfat_fs.ko` and reading
   `FsReadDir`'s caller.
3. The first frame's `r4 = 0x220` has a zero high half, so the element's copy
   stops there: the high half of `r4`, and `r7`, `r8`, are never written and
   keep the pre-overflow stack content. For `r4` to read `0x220` the half at
   `uniname+1430` must be zero. It is a file-dentry field the driver stored
   before the overflow, so the media controls it; confirm it in the simulation.
4. After the overflow the driver rewrites parts of the stream before the pop.
   Payload must stay at `+1420…`.
5. **`num_ext = 70` boot-looped the reference TV.** Use 67. Recovery from a
   hang is: remove the stick, power-cycle.
6. `ldm sp, {…, sp, pc}` (the "sp" field) is UNPREDICTABLE per the ARM ARM.
   It worked on the reference set.
7. The gadget is in a data table. The mapping makes that executable on this
   kernel only if it was on the reference set's identical image.
8. `dropbear` is unsigned: it needs the `nikem-uep` variant (UEP gate patched
   to report "signature correct").

---

## 6. Next steps, in order

1. **Re-obtain the builder.** Clone `https://github.com/gtalusan/samsung-tv-usb-root`
   (the first session pinned `f05e9574b2`; not vendored here) and compare its
   `nikem` profile against §2.4. `USB-EXPLOIT.md` §6.1 describes how the
   images were built from it.
2. **Confirm 1420** from `exfat_fs.ko` (needs the foothold, §8).
3. **Build and simulate offline.** `mk_trigger.py` + `simloop.py` should
   reproduce the write-up's §5.1 table (`+520 … +556`, 1980 B, 66 iterations).
   `lab-exfat/exfatgen.py` already builds a checksum-valid exFAT image.
4. **The hardware run**, with the user's go-ahead and the listeners up
   (`USB-EXPLOIT.md` §7). Stop before this and ask.
5. **Persist** from the root shell: `persistent-hook/apply-persistent-hook.sh`
   then makes the boot hook real on this TV.

If the `ldm ip` hop fails on hardware for a reason not on the list above,
`lab-exfat/pivot_scan.py` has a fallback that moves `sp` into the payload
through boot-only code at `0xc00096c8` (`ADDRESSES-FXZC.md` §6). It is scanned,
not built.

---

## 7. File map

```
HANDOFF.md                          this file
lab-exfat/ADDRESSES-FXZC.md         the evidence: mapping, table, cave, frame, withdrawals
lab-exfat/selfcheck.py              asserts all of it on raw bytes; stdlib; exits 0
lab-exfat/kernelimage.py            the ONLY way to touch the kernel image (mapping)
lab-exfat/mapping_test.py           mapping + §4 table; --symbol <name> looks up exports
lab-exfat/komodule.py               exfat_core.ko by symbol, relocations resolved
lab-exfat/kdis.py                   disassemble a VA range (capstone)
lab-exfat/pivot_scan.py             fallback pivot candidates (informational)
lab-exfat/simloop.py, exfatgen.py   driver-loop model, exFAT image builder
FINDINGS-FXZC.md                    live-session notes; §5.3, 5.5–5.8 corrected
USB-EXPLOIT.md                      the write-up. §4 is correct
DEBLOAT-STATE.md, FINDINGS.md, WRITEUP.md   the upstream author's FXZA. Not this TV
persistent-hook/                    boot hook + installer (needs a root shell)
tools/tee-client/                   TEE decrypt client (netcoreapp3.0)
tools/foreshell.py                  sdb → callback shell as uid 901
backups/artifacts/                  uImage-2743.bin, exfat_core.ko, toc.bin
```

Not on this machine: the upstream clone (`/tmp/gt-tvroot`), `arm-none-eabi-gcc`
(`/tmp/arm-tc`). `/tmp/venv-cs` (capstone 5.0.7) existed on 2026-12-16; `/tmp`
is volatile. `selfcheck.py` does not need it.

---

## 8. Operational notes

* `selfcheck.py` first: `python3 lab-exfat/selfcheck.py` must print ALL CHECKS
  PASS (0.3 s).
* **Quote the payload in single quotes** on the host, or `$(…)` expands here.
* No `timeout` binary on the TV.
* The foothold refused three injections in a row on the evening of 2026-12-16
  (`SDB injection exited 1: closed`, no callback). From the host this is
  indistinguishable from a blocked callback (`docs/methodology/01-foothold.md`:
  "if the TV→host direction is blocked, the command runs and you see nothing"),
  and the UFW rule for port 38000 could not be checked without sudo. Ask the
  user to run `sudo ufw status`, and to power-cycle the TV (unplug 30 s) if the
  rule is there.
* `foreshell.py --recover` re-injects after "closed" on the assumption that a
  closed session proves the command never ran. That is the first session's
  inference and is **not established**; a blocked callback may end the same
  way. Only use `--recover` with idempotent commands.

---

## 9. Housekeeping owed

* `sudo ufw status`: confirm `allow from 10.0.0.60 to any port 38000 proto tcp`
  is present while working, and remove it when done.
* `sdb kill-server` leaves the TV connection clean.
* The user must add Twizen inside TizenBrew (`@jjg0/twizen`) — manual step.
* Nothing has been committed to the remote. The FXZC docs name this TV's DUID;
  scrub before any push to the upstream author's repository.
