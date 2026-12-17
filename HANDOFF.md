# HANDOFF — Samsung QN65Q70TAFXZC (T-NKMAKUC-2743.0) rooting project

State of the work as of 2026-12-16, after the first successful run. Written
for another agent picking this up cold. Read `ROOT-FXZC.md` for what was run
and seen, and `lab-exfat/ADDRESSES-FXZC.md` for the evidence behind every
technical claim.

**The first session's version of this file is in git (`07a6245`). Its central
technical conclusion was wrong. §3 lists the withdrawn claims; do not rebuild
on anything from that file without checking it against §3.**

---

## 0. The one-paragraph summary

**This TV is rooted, on demand.** On 2026-12-16 the USB image built from the
repo's own write-up gave a root shell (`uid=0(root) gid=0(root) context="_"`,
`ROOT-FXZC.md`). The chain is the documented one: the exFAT `num_ext`
overflow, `ffsReadDir`'s saved registers, the `ldm ip` gadget at
`0xc05455bc`, a copy into the kernel cave, and `call_usermodehelper` running
a signed `/bin/bash`. Every address in it is correct as written in
`USB-EXPLOIT.md`; the first session had retired that chain over a mapping
error. Root lasts for one boot: **nothing persistent has been installed.**
With the stick in, the trigger fires at every boot and a root shell arrives
on the host's listener.

Known cost of the chain, carried on every run: a 1980-byte overflow ends
272 bytes past the top of the scanning thread's kernel stack (§5.1). The
first run showed no kernel fault line in the log; that is one data point.

Still the user's decisions: persistence, unsigned binaries, the debloat for
real, cleanup (§6).

---

## 1. Device and environment

| | |
|---|---|
| TV | Samsung **QN65Q70TAFXZC**, 10.0.0.60, platform `20_NIKEM_QTV`, Canada |
| Firmware | `T-NKMAKUC-2743.0`, Tizen 6.0, Linux 4.1.10, ARMv7. `/bin/bash` is 3.2; `/bin/sh` is bash |
| Host | 10.0.0.72 (this machine); the TV's Developer Mode points at it |
| sdb | `sdb connect 10.0.0.60:26101`. Injections come in a small budget that refills with time (§9) |
| Shell as `uid 901` | `tools/foreshell.py --tv 10.0.0.60 --callback-port 38000 '<cmd>' <secs>` |
| Root shell | `nc -lv 38000` on the host, then boot the TV with the stick in. **Port 38000 is shared**: while `nc` holds it, `foreshell.py` cannot |
| USB stick | Lexar, ~8.0 GB, serial `AAZA479EWIPW7QPS`. **Now carries the trigger image** (§2.7). Never mount it on a PC or Mac afterwards. Rewriting it needs `sudo` |
| Firewall | `allow from 10.0.0.60 to any port 38000 proto tcp` |
| Firmware archive | `/home/jchowdhary/Downloads/T-NKMAKUC.zip` (1.69 GB, one encrypted `upgrade.msd`) |
| Repo | A fork of the upstream author's `github.com/cfloinc/samsung-tv-tizen-root`, whose author's own TV (a **FXZA**) is the "reference unit". Pushed to **`github.com/Corsage/samsung-q70t-tizen-root-cad`** (remote `origin`, public); the upstream author's repo is kept as remote `upstream`. `backups/` is gitignored and never pushed (it holds this TV's DUID and the signing password) |
| Upstream tooling | `../upstream-tvroot` = `gtalusan/samsung-tv-usb-root` @ `f05e957` (has `build-nikem-usb.py`, the builder stripped from this repo) |
| Build output | `../build/` (image, logs, the second stage) — outside the git repo |

---

## 2. What is established

### 2.1 Root — achieved 2026-12-16

The first run of `../build/nikem-usb.img`: the TV connected to the host's
listener and printed `KERNEL-STAGE-OK`; `id` printed `uid=0(root)
gid=0(root) context="_"`. Procedure, transcript and what it does not show:
`ROOT-FXZC.md`.

### 2.2 Debloat — does not persist without root (measured)

Read-only check at uptime 395 s after a reboot, before the run:

```
/run/.tvroot-hook, /run/.tvroot-debloat:   No such file or directory
/opt/usr/share/tvroot:                      No such file or directory
sha256 /etc/profile.d/bash_prompt_custom.sh effe97f8ec94…   <- the VENDOR hash
masks in /run/systemd/system:               0
acr.service active   background-update.service active
contents-recognition-service.service active   vision-data-recognition-service.service active
```

The first session's "debloat … persists without root" was carried over from
the reference unit's `DEBLOAT-STATE.md`. What survives a reboot is the
installed apps. `background-update.service` is active: an OTA could change
the kernel and void the work in this repo.

### 2.3 TEE decryption — proven and reusable

* `tools/tee-client/` (C#, **must target `netcoreapp3.0`**; the TV has no
  .NET 8 and an 8.0 build exits silently) decrypts firmware sections through
  the TV's own TrustZone TA as `uid 5001`, no capabilities. Installed as
  `org.tvroot6.tee`.
* Output must go under `/opt/usr/home/owner/share/tmp/sdk_tools/profctl/`
  or `sdb pull` refuses it.

### 2.4 Kernel and modules recovered

```
backups/artifacts/uImage-2743.bin   7,041,280 B  sha256 72b2673e1e7b…6453
backups/artifacts/exfat_core.ko        65,198 B  sha256 9905f0dd05de…3d48
backups/artifacts/exfat_fs.ko          29,566 B  sha256 ecba9abb4124…cff42
backups/artifacts/toc.bin               3,984 B
```

The image's banner has the same builder host, compiler and build stamp as
the `/proc/version` the first session recorded from the TV.

### 2.5 The write-up's address table is correct as written

`selfcheck.py` asserts every entry of `USB-EXPLOIT.md` §4 on raw bytes at
the address as written, and four independent facts fix the address mapping
(header, pointer test, signatures, the kernel's export table):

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

### 2.6 The primitive and the frame, from the module bytes

`num_ext = 67` makes the driver write 66 elements of 30 bytes over
`ffsReadDir`'s `uni_name` (`fp - 560`). Saved `r4` is at `uniname + 520` …
saved `pc` at `+556`. On the path the trigger takes, `ip = r7 + 0x310` is a
live pointer into the overflow; `exfat_iterate` (in `exfat_fs.ko`) passes
`de = sp + 40`, which puts `ip` at `uniname + 1420` exactly. The success-path
gate, the clobbers, and how far the overflow reaches:
`lab-exfat/ADDRESSES-FXZC.md` §3–§4.

### 2.7 The image

```
../build/nikem-usb.img   79,691,776 B (76 MiB)
sha256 03a937f4e7ac0e19ea5bab06b63ef246c34bd29adca70fcb8e21e7589db0611d
```

Built 2026-12-16 with upstream's recipe, from `upstream-tvroot/`:

```
python3 build-nikem-usb.py --profile nikem --beacon 10.0.0.72:38000 \
    --out ../build/nikem-usb.img --payload-dir ../build/p2 --force
```

* `nikem`, not `nikem-uep`: no UEP patch, nothing that outlives the boot.
* p1 (8 MiB exFAT, LBA 2048): the trigger, `num_ext` frozen at 67.
  Deterministic: two builds give a byte-identical p1.
* p2 (64 MiB, FAT32 although the builder's comments say FAT16): one file,
  `../build/p2/stage1.sh`, which only writes `/opt/usr/share/tvroot/proof.txt`.
* Kernel stage 388 bytes, cave blob 540 bytes. The beacon opens a root shell
  to `10.0.0.72:38000` and prints `KERNEL-STAGE-OK`.

**The builder's own "simloop verification" step verifies nothing** (it passes
the whole disk image to the simulator, which reads the MBR). The image was
verified with `lab-exfat/verify_trigger.py` (72/72) and with upstream's
simulator on the extracted partition, identical to the output the write-up
recorded.

---

## 3. Withdrawn: the first session's claims

| Claim | Status |
|---|---|
| "The §4 table is uniformly offset by +0x40" (an "erratum") | **Wrong.** The table is right. The file was read at `VA - 0xc0008000` with no header adjustment |
| Cave `0xc0008398..0xc0009040` | Wrong; 0x40 high. A copy placed by it overruns live code by 64 bytes |
| "The `ldm ip` gadget does not exist"; gadget, `ip`, `DEST`, `FAKE_SP`, chain all "VOID" | **Wrong.** The gadget is at `0xc05455bc`, decodes to the wanted instruction, and has now carried a root shell on this TV |
| "Kernel root … believed not reachable on this firmware with the tooling that exists" | Wrong. Reached with the write-up's own chain |
| "31,228 LDM-from-`ip` encodings … nearly all ordinary epilogues" | They are `ldm sp`. `ldm ip`: 45 |
| "Every `bl` is `0xebfffffe`"; "No symbol source exists" | 95,645 real `bl`s; the export table is in the image (8,842 records) |
| Destination "in `count_dos_name_entries`" | It is `ffsReadDir`'s `uni_name` |
| Debloat persists "without root" | Measured: nothing persists (§2.2) |
| Defects in upstream's `nikem` profile / `build_cave_blob.py` ("truncates r4/sp/pc at a zero halfword") | Not so. The one NUL unit is `copy_len`'s high half, deliberate and documented in the builder |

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

| Step | Status |
|---|---|
| Overflow; `ffsReadDir` returns with attacker `r4`–`sl`, `fp`, `sp`, `pc` | Verified from `exfat_core.ko`; replayed on the image; **ran** |
| Success-path gate (driver recomputes name length and hash) | Verified from the module; the image passes; **ran** |
| `pc = 0xc05455bc`: `ldm ip,{…}` with `ip = uniname+1420` | Verified from both modules; **ran** |
| Copy window, saver, flush wrapper, stage-0, every frame | Verified; **ran** |
| Stage: `call_usermodehelper("/bin/bash", {"bash","-c",cmd,NULL}, NULL, 0)`, then park | Disassembled; NULL `envp` is fine on this kernel; **ran** |
| Ran on the reference FXZA | The write-up's account, one run |
| Ran on **this** TV | **Yes — 2026-12-16, root** (`ROOT-FXZC.md`) |

---

## 5. What is not verified — the risks

These hold for **every** run, including the one that succeeded.

1. **The chain overruns the kernel stack by 272 bytes.** With `num_ext = 67`
   the overflow ends at `uniname + 1980`; the top of the scanning thread's
   8 KB kernel stack is at `uniname + 1708` on the `getdents` path. The last
   272 bytes land in whatever memory follows that stack, which is not the
   thread's own and can differ per boot. The stage's `argv` array sits beyond
   the top too. `panic_on_oops` is 0 on this TV (live value), so a crash in a
   thread kills the thread rather than rebooting; corruption of *another*
   task's data is what that does not protect against. **First run: no
   `Oops`/`BUG:`/paging/call-trace line in `dmesg`** (the lines the user's
   grep showed were `alsa_debug:` false positives) — one data point.
   `lab-exfat/stack_margin.py`; `ADDRESSES-FXZC.md` §3.
2. **A parked thread holds the trigger volume's locks until reboot.** By
   upstream's design (a clean-return stage boot-looped a Q85R); the author's
   `docs/loopback-uep.md` says the same of his TV. Measured on the first
   run here: **anything that reads the trigger volume's root directory
   blocks in uninterruptible sleep**, including a shell glob under
   `/opt/media/*/`. `storaged` and `media-server` were stuck that way, so
   another USB drive and the TV's "remove USB" action are expected to hang
   too (inferred, not tried). Reboot without the stick for a clean state.
3. **`num_ext = 70` boot-looped the reference TV** (362 bytes past the top).
   The builder freezes 67. Recovery from a hang: remove the stick, power-cycle.
4. The listener must be up before the TV enumerates the stick, or the
   stage's `exec 9<>/dev/tcp/…` fails and nothing happens. Reboot with the
   stick still in to retry.
5. **The second stage does not run on this TV; cause established.** Both
   partitions mount (`/opt/media/USBDriveA1`, `USBDriveA2`), but the stage's
   search is `ls /opt/media/*/stage1.sh`, and bash's expansion of that
   pattern reads the trigger volume's root directory before `ls` starts
   (`ROOT-FXZC.md`). Root does not depend on it. Longer root scripts have to
   be brought in another way (§6.1). The author's later notes mount p2 from
   the stage itself (`docs/uep-bypass.md`: `mount -t vfat /dev/sda2 /tmp/p2`);
   the stage in upstream's builder is his earlier one. **If the image is
   ever rebuilt, do that, or at least name p2's mount point explicitly**
   (the reference set mounts it at `/opt/media/USBDriveA2`; confirm on this
   one) instead of globbing under `/opt/media/*/`.
6. `background-update.service` is active: an OTA could change the kernel.

**First run, kernel log:** no `Oops` / `kernel BUG` / `Unable to handle` /
`Internal error` / `Call trace` / `corrupt` line at all through 17 minutes
after boot. One data point for §5.1.

---

## 6. From here

### 6.1 Getting root again

Listener up (`nc -lv 38000`), TV off (unplug 30 s), stick in, TV on. The
shell is a raw TCP connection with no terminal on the TV's side: **type one
command per line**; pasted multi-line text arrives joined. Closing `nc` ends
the shell.

The image's own route for scripts (the second stage on p2) does not work on
this TV (§5.5), and nothing in a root command may touch
`/opt/media/USBDriveA1` or `USBDriveA2`, or glob under `/opt/media/*/`: it
blocks. For anything longer than a line: put the script on the TV another
way, then `bash -c "$(cat FILE)"` in the root shell — the form the repo
documents as the one Tizen's script check does not refuse. Candidates,
none tried yet: `sdb push` to `/home/owner/share/tmp/sdk_tools/` (persistent,
does not use port 38000), or a second `nc` on a port of your choosing with
`cat > FILE`.

### 6.2 What the upstream author did once he had root

From his own record (`FINDINGS.md` §16–§22 and §26, `WRITEUP.md` §2,
`docs/loopback-uep.md`, `docs/uep-bypass.md`, the git history):

1. **Day of root (2026-10-21).** `id`, `uname -a` — the same `bash-3.2#`
   and the same `uid=0(root) … context="_"` as here — then the debloat by
   hand, and establishing which mechanisms survive: `systemctl mask` fails
   on the read-only `/etc`; masks in `/run/systemd/system` work but are
   tmpfs; `ConditionPathExists` markers in `/opt` persist (§16).
2. **The stick's second stage never worked for him either.** "stage1
   auto-execution: still never field-verified … did not produce
   proof.txt" (§18.2). Longer stage commands pushed the cave past 547
   bytes, hence `num_ext = 70`, hence boot loops (§18.1). His later notes
   give the reason: reads of the crafted mount hang and stall every
   mount-table walker (`docs/loopback-uep.md`, "Why the stick had to go").
3. **Persistence (2026-10-22 to 24).** The 776-byte in-place patch of
   `/etc/profile.d/bash_prompt_custom.sh` on the raw rootfs partition, with
   `sh -c "$(cat …)"` to get around UEP's script check; debloat verified at
   boot + 0.74 s with no stick (`WRITEUP.md` §8–§10).
4. **Root without SSH: the command agent (2026-10-24).**
   `persistent-hook/agent.sh`, started by the boot hook, runs job files from
   `/opt/usr/share/tvroot/cmd/in/` as root by content. The foothold user
   drops a file in; root executes it. Still his everyday route.
5. **SSH: yes, with the signature check patched — then switched off by
   default.**
   * An unsigned SSH server needs UEP down. His first idea (`nikem-uep`:
     overwrite the verifier's entry at `0xc01de028`) was never run on the
     Q70T; a Q90T owner reported it boot-looping there (§17.1).
     **Upstream's builder still ships that variant; do not use it.**
   * What worked (2026-10-26, §22.5c): force the verifier's three
     `ldr r3,[r3]` gates (`0xc01de10c`, `0xc01de23c`, `0xc01de524`) to
     `mov r3,#0`, RAM-only, written by the exploit's own kernel stage; then
     a static `dropbearmulti` under `/opt/bin`, host keys under
     `/opt/etc/dropbear` passed with `-r` (`-R` would write to the read-only
     `/etc/dropbear`), key-only login, port 22. Verified, then made to
     happen "at every cold boot, no USB stick" by firing the image from a
     loop device.
   * 2026-11-09 he made the boot-time fire opt-in and left it **off**: the
     parked task cannot be frozen and breaks standby (§26). Default boots
     give masks, hosts sinkhole and agent, no UEP patch, no SSH.
     `persistent-hook/fire-uep.sh` brings SSH up on demand; reboot after.
6. Also a hand-built kernel module that reads live kernel memory
   (2026-10-27), research only.

All three of his gate sites hold `ldr r3,[r3]` in this TV's kernel image
and `s_uepStatus` (`0xc069342c`) is 1 there.

**What that means for this TV.** SSH here needs the signature check patched
by the kernel stage itself: there is no user-space route to kernel memory on
this firmware (`sdp_mem` is dead, `WRITEUP.md` §12). So it means a rebuilt
image whose stage writes the three gates. The stage grows, and the cave must
stay within 547 bytes to keep `num_ext = 67`, so the second-stage search has
to go — it cannot work here anyway. The SSH server and its keys go onto
`/opt` beforehand through the foothold. The check then stays down for that
boot only. From his notes: with the stick in, do not put the TV into
standby; cold-boot it instead.

### 6.3 The user's decisions, in the root shell

Nothing below has been done.

* **Persistence.** `persistent-hook/apply-persistent-hook.sh` patches
  `/etc/profile.d/bash_prompt_custom.sh` in place on the raw rootfs device
  (`/dev/mmcblk0p19`), which makes the boot hook real without the stick. It
  is the upstream author's procedure for his set; on this TV the vendor file's
  hash matches what the script requires (`effe97f8…`). It writes to a
  partition raw: read it, and its rollback, before running it.
* **Unsigned binaries** (an SSH server, kernel modules): needs the
  signature check patched by the kernel stage, in a rebuilt image (§6.2,
  "What that means for this TV"). Not upstream's `nikem-uep` variant, and
  not from the root shell.
* **The debloat for real**: `persistent-hook/debloat.sh`, once the hook exists.
* **Cleanup**: done — the two stray empty files were removed from the root
  shell.
* **A variant that stays inside the stack** (optional hardening of §5.1).
  Feasible, not built: `num_ext = 57`, a stage of at most 108 bytes whose
  command is about 26 characters, `eval "$(cat /opt/media/x)"`, with `x`
  staged beforehand through the foothold (`/opt/media` and `/var/tmp` are
  writable by it and persistent; `/tmp` is tmpfs). The kernel image holds
  `"/bin/sh"` at `0xc058c094`. Costs: a stage nobody has run, `num_ext` 57
  instead of the now field-proven 67, one file on `/opt`. Gains: no write
  into memory that is not the thread's own.

### 6.4 When done with a session

Reboot the TV **without the stick** (clears the parked thread and the
volume's locks). Take the stick out if root-at-boot is not wanted.

---

## 7. Fallback pivot

Not needed: the `ldm ip` hop worked. `lab-exfat/pivot_scan.py` still lists a
route through boot-only code at `0xc00096c8` (`ADDRESSES-FXZC.md` §6) should
the chain ever fail on a future firmware.

---

## 8. File map

```
HANDOFF.md                          this file
ROOT-FXZC.md                        the run record: what was run, seen, and not shown
lab-exfat/ADDRESSES-FXZC.md         the evidence: mapping, table, cave, frame, gate, stack extent
lab-exfat/selfcheck.py              asserts it all on raw bytes; stdlib; exits 0
lab-exfat/verify_trigger.py         verifies a built image: 72 checks; independent of the builder
lab-exfat/stack_margin.py           how far a 1980-byte overflow reaches past the kernel stack
lab-exfat/kernelimage.py            the ONLY way to touch the kernel image (mapping, encoders)
lab-exfat/mapping_test.py           mapping + §4 table; --symbol <name> looks up exports
lab-exfat/komodule.py               exfat_core.ko / exfat_fs.ko by symbol, relocations resolved
lab-exfat/kdis.py                   disassemble a VA range (capstone)
lab-exfat/pivot_scan.py             fallback pivot candidates (informational)
lab-exfat/simloop.py, exfatgen.py   driver-loop model, exFAT image builder
FINDINGS-FXZC.md                    live-session notes; §5.3, 5.5–5.13 corrected/added
USB-EXPLOIT.md                      the write-up. §4 is correct
DEBLOAT-STATE.md, FINDINGS.md, WRITEUP.md   the upstream author's FXZA. Not this TV
persistent-hook/                    boot hook + installer (needs a root shell)
tools/tee-client/                   TEE decrypt client (netcoreapp3.0)
tools/foreshell.py                  sdb → callback shell as uid 901
backups/artifacts/                  uImage-2743.bin, exfat_core.ko, exfat_fs.ko, toc.bin
../upstream-tvroot/                 builder and simulators (gtalusan @ f05e957)
../build/                           nikem-usb.img, build logs, p2/stage1.sh
```

`/tmp/venv-cs` (capstone) existed on 2026-12-16; `/tmp` is volatile.
`selfcheck.py` and `verify_trigger.py` do not need it.

---

## 9. Operational notes

* `python3 lab-exfat/selfcheck.py` must print ALL CHECKS PASS (0.3 s).
* **Quote the payload in single quotes** on the host.
* No `timeout` binary on the TV.
* **Port 38000 is the only inbound port the firewall passes.** `nc -lv 38000`
  and `foreshell.py` cannot both use it.
* **Foothold:** `sdb` stays connected and `sdb shell "0 applist"` keeps
  answering while injections are refused with `SDB injection exited 1:
  closed`. Observed 2026-12-16: the first two injections after a boot
  worked, the third was refused, daemon restarts did not recover it, and
  after 35 minutes without an attempt it worked again. It is a budget that
  refills with time. Space TV operations out, most important first.
* `foreshell.py --recover` re-injects after "closed" on the assumption that a
  closed session proves the command never ran. That is the first session's
  inference and is **not established**. Only use it with idempotent commands.
* The foothold user can create files in `/opt/share` and `/opt/usr/share`
  but cannot remove them.

---

## 10. Housekeeping owed

* Remove the UFW rule for port 38000 when done with the TV.
* `sdb kill-server` leaves the TV connection clean.
* The user must add Twizen inside TizenBrew (`@jjg0/twizen`) — manual step.
* **The fork is public.** It names this TV's DUID in one line of
  `FINDINGS-FXZC.md`, plus LAN addresses and the stick's serial. None is a
  credential; strip them before opening a pull request against the upstream
  author's repository.
* The first session's `p2` payload (dropbear, keys) is not in the repo; if
  dropbear is wanted, it has to be rebuilt.
