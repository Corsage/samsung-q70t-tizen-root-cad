# Findings — QN65Q70TAFXZC (CA) on T-NKMAKUC-2743.0

Working notes from the live sessions. Everything here was **measured on the TV**
unless marked *(repo)*. Companion to `FINDINGS.md`, which describes the
reference **FXZA** unit. Read the delta section first: several defaults differ.

Session hardware: TV `10.0.0.60`, host `10.0.0.72` (Ubuntu), DUID from
`0 getduid` = `BDCFU2PBP5YGC`. API `duid` = `uuid:c777d160-…`; `model` =
`20_NIKEM_QTV`; `countryCode` = `CA`; `networkType` = `wireless`.

## Identity gate — PASS (measured)

| Check | Value |
|---|---|
| `/proc/version` | `Linux version 4.1.10 (abuild@B3203DRG) (gcc 6.2.1 20161213 (Tizen/Linaro GCC 6.2.1 2016.12/VDCosmos-20190704 7.13)) #1 SMP PREEMPT Thu Jul 2 08:49:56 UTC 2026` |
| `exfat_core.ko` sha256 | `9905f0dd05deac7431b4e004288e9960ad6150a1f0959ea0506cc20ccc763d48` |
| `exfat_core.ko` md5 | `865db3ef9245ea97bcf265ca592f57c9` |
| `exfat_fs.ko` sha256 | `ecba9abb41246e94310c1f4cefb887e54a3c7f554220e747b71715a0fb6cff42` |

The banner and both module hashes match the repo's reference. That is
**necessary, not sufficient**: the reference unit is FXZA, this one is FXZC, and
firmware strings alone do not prove that kernel gadget addresses and raw-block
offsets transfer. Phase 5.4 (SWU layout + TEE decrypt) is still required before
any write.

## Foothold (measured)

* Injection runs as `uid=901(sdk)`, `context="System"` — **not root**.
* Working host firewall pattern: UFW `default deny incoming`; a single narrow
  rule `allow from 10.0.0.60 to any port 38000 proto tcp` plus
  `foreshell.py --callback-port 38000`. An ephemeral port is dropped by
  default-deny and presents exactly like a TV that never dialled back, so always
  use a fixed permitted port before blaming the TV.
* **`sdb shell '0 applist'` works while injections are refused.** It is the
  special case documented in `docs/methodology/01-foothold.md`; do not read it
  as "the injection is healthy".

## Environment deltas from the reference unit

1. **No `timeout` binary on the TV.** Any payload using `timeout …` fails with
   exit `127`. Use `systemctl --no-block` and `&`/`kill` instead. This alone
   produced several "closed" refusals before it was spotted.
2. **AirPlay is `static`, not disabled, on this unit.**

   | unit | `list-unit-files` | active state |
   |---|---|---|
   | `com.samsung.tv.airplay-service.path` | `static` | — |
   | `com.samsung.tv.airplay-service-2.path` | `static` | — |
   | `com.samsung.tv.airplay-service.service` | `disabled` | `active` |
   | `com.samsung.tv.airplay-service-2.service` | `disabled` | `failed` |

   The repo's debloat v9 notes say these were *inactive* on FXZA. Here AirPlay
   is running out of the box, and the `.path` units are `static` so `disable`
   cannot remove them.
3. Packages: `airplay-app` = `com.samsung.tv.airplay-app`,
   `airplay-service` = `com.samsung.tv.airplay-service`. Third-party streaming
   apps present and **removable candidates** (not removed):
   `MCmYXNxgcu.DisneyPlus`, `rJeHak5zRg.Spotify`, `3KA0pm7a7V.TubiTV`,
   `GHI3a0zMSx.XboxGamePass`, `AQKO41xyKP.AmazonAlexa`,
   `IohB833qj0.Fitplan`, `EMuigH474Q.JillianMichaelsFitnessApp`.
   **Keep as user apps:** `org.tizen.netflix-app`, `org.tizen.primevideo`,
   `9Ur5IzDKqV.TizenYouTube`, `MCmYXNxgcu.DisneyPlus` if the user keeps it —
   confirm per package.
4. **Plex and Jellyfin are NOT installed** on this unit (`0 applist` has no
   match). They must be sideloaded before they can appear on a shelf.
5. Storage: `/opt` (`/dev/mmcblk0p21`, 3.9 GB) is **68 % used, ~1.3 GB free** —
   well past the 70 MB the installer wants.

## Tooling repair (host, this repo)

`tools/foreshell.py` as shipped could not work: it imported
`samsung_tv_root.sdb`, a module that was not in the repository at all.

* Vendored the upstream transport (`chris-ritsen/samsung-tv-root`, commit
  `1f167702fc50b5ae6b51a0195b25139442c7a`, Unlicense, stdlib only) into
  `src/samsung_tv_root/`.
* **Removed the blind command re-execution.** The old `for attempt in range(3)`
  re-injected after *any* failure, including a missing callback — i.e. it could
  run a raw-block write twice. It now retries transport setup only.
* `--recover N` is the single exception, and only when sdb answers
  `SDB injection exited 1: closed`, which proves the TV never ran the command.
  A missing callback is never retried at any `N`.
* The TV command's `[exit:N]` is now the host exit status (it used to return 0
  whenever the callback arrived, even if the command failed).
* `--callback-port`, argument validation, `tvroot-app/foreshell.py` launcher,
  13 offline tests (`python3 -m unittest discover -s tests`).

## Operator note: quote the payload in SINGLE quotes

Passing the command in double quotes lets **this host** expand `$(…)` and
backticks. One census was silently sent as `echo up=21562`. Always:
`foreshell.py 'cat /proc/uptime …'`.

## Pre-root state to preserve

* **2026-12-15 live check:** the kernel identity gate is complete, including
  `exfat_fs.ko` SHA-256
  `ecba9abb41246e94310c1f4cefb887e54a3c7f554220e747b71715a0fb6cff42`.
  AirPlay is active out of the box despite `disabled` unit-file state:
  `com.samsung.tv.airplay-service.service` is `active`, service-2 is `failed`,
  and both static `.path` units are `active`. No AirPlay unit was stopped or
  masked during the read-only census.

* `tests/agent-crash.sh` **fails** against `persistent-hook/agent.sh` v3: a job
  that reboots is replayed every boot (issue #3). Deferred until after root.
* Before any Phase 5 work, `debloat.sh`'s `UNITS`/`STOPS`/`PKGS` must be
  reconciled with the AirPlay decision (see the open question in the session).

## Baseline inventory

`backups/applist-before.txt` (392 packages) and `backups/duid.txt` were taken
before any change.

## Phase 2 finding — these apps are NOT uninstallable (measured)

The runbook assumed Phase 2 uses `sdb uninstall <pkgid>`. On this unit that
cannot work, for two independent reasons:

1. `sdb uninstall` answers `Undefined Error [-999] failed` and **sdb still
   exits 0**. The app list is unchanged afterwards. Never trust that exit code;
   diff `0 applist` instead.
2. Through the injection, `pkgcmd -u -n <pkgid>` says
   `package is not in pkgmgr_info DB` / `package is not installed`, and
   `pkgcmd -s` returns `-999`. These preinstalled tiles (Tubi, Xbox Game Pass,
   Amazon Alexa, Fitplan, Jillian Michaels) are **preload app IDs served by the
   TV's store layer**, not installable packages. This is the same wall recorded
   in `FINDINGS.md` §17.2: *preload packages cannot be uninstalled even as
   root* (`Operation not allowed [-4]`); there the durable route was
   marker-based service disabling.

Consequence: "remove the bloat" before root can only be **deactivation**
(`pkgcmd -D -t app -n <pkg> --uid 5001`, which the repo also observed reverting
itself) or **hiding** them from the launcher/shelf. A real removal is not
available pre-root, if at all.

Do not run `grep -r` over `/usr/share` through the injection: it stalled and
the callback stopped responding. Read specific paths instead.

---

# Phase 5 — root path: what was proven, what is still open

Measured 2026-12-15/16 on the Q70TAFXZC, `T-NKMAKUC-2743.0`. Everything below
is either reproduced on this TV or derived from an image verified by SHA-256.

## 5.1 The debloat is gated on root. Confirmed three times.

| Attempt as `uid 901` (`context="System"`) | Result |
|---|---|
| `systemctl mask background-update.service` | `Failed to mask unit: Access denied` |
| `systemctl mask hbbtv-service.service` | `Failed to mask unit: Access denied` |
| `echo … > /etc/profile.d/probe.sh` | `Read-only file system` |
| `sdb uninstall <preload pkg>` | `Undefined Error [-999]`, **exit 0**, nothing removed |

`/` is a read-only vdfs; `/opt` is `/dev/mmcblk0p21`, `rw`. There is no
non-root route to a persistent mask. `persistent-hook/debloat.sh` and
`hosts.block` are only useful once the profile.d hook exists, and that hook
requires one root write.

Useful for later: `uid 901` **can create** files in `/opt` but **cannot
unlink** them (parent dirs are `root:root 755`).

## 5.2 TEE decryption works on this TV (proven)

The firmware container decrypts through the TV's own TrustZone TA from an
ordinary managed app — `uid 5001`, no capabilities. This is the reusable
capability, independent of the root exploit.

* Client: `tools/tee-client/` (C#, legacy TEEC ABI: 60-byte `TEEC_Operation`,
  12-byte params, one byte per `paramTypes`, shared-memory buffers).
  Installed as **`org.tvroot6.tee`**; remove with `tizen uninstall
  org.tvroot6.tee`.
* **It must target `netcoreapp3.0`.** This TV ships
  `Microsoft.NETCore.App` `2.0.0 / 2.1.0 / 2.1.1 / 2.1.4 / 3.0.0` — there is
  **no 8.0**, so an SDK-default build exits silently having written no log.
* Inputs `toc.bin` + `section.bin` (+ `salt.bin`) go to
  `/opt/usr/home/owner/share/tmp/sdk_tools/profctl/`. The **output must be
  written under that same `profctl/` directory** or `sdb pull` refuses it.
* `sdb pull` whitelist is the `profctl` directory only. Reading the result out
  of a first run: `profctl_teetoc.log` holds a short ciphertext preamble then
  the tree at the `Tizen Software Upgrade Tree Binary Format ver. 1.9` marker.

Results measured here:

| Step | Expected (doc §4) | Measured |
|---|---|---|
| TOC decrypt (3984 B ciphertext) | tree magic | ✅ `ver. 1.9`, all 9 sections, product string `T-NKMAKUC` |
| `uImage` size / `padOK` | `0x6b7110` / `True` | ✅ `7041280 + 16 pad`, `padOK=True` |
| CRC32 | `0xa4af26ca` | ✅ `0xa4af26ca` |
| **SHA-256 of `uImage`** | `72b2673e…6453` | ✅ **identical** |

**This build's kernel is byte-identical to the image the research addresses.**
The `exfat_core.ko` hash also matches (`9905f0dd…d48`), pulled from
`/lib/modules/4.1.10/kernel/exfat_core.ko`. Kept at
`backups/artifacts/exfat_core.ko`.

## 5.3 The §4 address table is uniformly offset by +0x40

`USB-EXPLOIT.md` §4 places the exploit's symbols at `VA - 0xc0008000`, but
this section is a u-boot **uImage** whose payload begins at `0x40`. Doc 04
warns about exactly this ("Miss that 64-byte header and every address you
compute is off by 0x40 … enough to patch the wrong instruction"). **§4's
table is wrong; its prose is right.**

Verified against `uImage-2743.bin` with capstone (ARM mode) at the real
addresses — each by an independent, unique signature:

| Symbol | §4 | **Real (FXZC)** | Evidence |
|---|---|---|---|
| ~~`ldm ip` gadget~~ | `0xc05455bc` | ~~`0xc05455fc`~~ | ❌ **RETRACTED — see 5.7.** That word is CJK font-table data decoded as an instruction |
| copy window | `0xc010f424` | **`0xc010f464`** | `mov r2,r4 ; mov r1,ip ; mov r0,r6 ; blx r3` — unique in 7 MB |
| `memcpy` | `0xc020b120` | **`0xc020b160`** | `push {r0,r4,lr}`, `subs r2,r2,#4`, `ands ip,r0,#3`, `ands ip,r1,#3` |
| `v7_coherent_kern_range` | `0xc001d808` | **`0xc001d848`** | `mrc p15,0,r3,c0,c0,1` (CTR) → `mcr p15,0,…,c7,c11,1` (DCCIMVAC) loop |
| `call_usermodehelper` | `0xc003b87c` | **`0xc003b8bc`** | prologue + `subprocess_info` setup; `0x20`/`0xd0` split on `wait` |
| post-copy saver | `0xc04b35d0` | **`0xc04b3610`** | `str r1,[r4,#0x18] ; sub sp,fp,#0x1c ; ldm sp,{r4,r5,r6,r7,fp,sp,pc}` |
| flush wrapper | `0xc00128ec` | **`0xc001292c`** | `add r1,r4,#0x1c ; mov r0,r4 ; bl 0xc001d848` |
| cave | `0xc0008358` | **`0xc0008398`** | zero-fill census: **3240 bytes**, the only region that size — matches the doc's "3240 zero bytes" |
| cave dest / `SAVE_IP` / `FAKE_SP` | various | ❌ **unverified** | derived from doc offsets + the retracted gadget, so void — see 5.7 |
| `schedule_timeout_uninterruptible` | `0xc05330e0` | `0xc0533120` | uniform shift (not signature-checked) |
| UEP gate | `0xc01de028` | `0xc01de048` | uniform shift — **do not patch**, see 06 |

Six are signature-verified **and** confirmed to sit inside a real function (a
`mov ip,sp ; push {...}` prologue within the preceding `0x2000` bytes); every one
is exactly `+0x40`. See 5.7 for what the seventh turned out to be.

## 5.4 No symbol source exists on this TV

`/proc/kallsyms` does not exist, there is no `System.map`, `dmesg` exposes no
symbols, and the image is stripped (no ELF header at `0x0` or `0x40`, no
`__symtab`). `kptr_restrict` is `0` and `/proc/modules` leaks module
addresses. **Kernel symbols must be derived by disassembly**, which is what
5.3 did. `pip` cannot reach the corporate mirror — install `capstone` with
`--index-url https://pypi.org/simple` into a venv.

## 5.5 The vulnerability, at the instruction level

`exfat_core.ko` here carries full symbols. The unsafe copy is in
`exfat_get_uni_name_from_ext_entry` (module off `0x1bc4`, 260 bytes):

```
0x1c40  mov  r3, #0x1e        ; 30 bytes per name entry
0x1c78  ldrh r2, [r1, #2]!    ; UTF-16 character
0x1c80  strh r2, [r3], #2     ; store — no bound check on r3
0x1c88  cmp  r3, r4           ; r4 = uniname + 30*num_ext
0x1c8c  bne  0x1c78
```

`num_ext` is never validated, so the store walks past the destination and
over the caller's saved registers. That is the whole primitive.

Corrected model (verified by disassembly of `0x1bc4–0x1c94`): `0x1c4c mla r5,
r3(#0x1e), r5, r4` / `0x1c50 sub r5, r5, #0x1e` give `end = dest + 30*(n-1)`, so
the loop is `n-1` iterations; each element restarts at `dest`
(`0x1c6c mov r3, r4`) and terminates on NUL. The destination `r4` is a **caller
stack buffer**, `count_dos_name_entries` (`0x1fc4`) doing `sub sp, sp, #0x24`.
`num_ext = 67` ⇒ 66 iterations ⇒ 1980 bytes, reaching all ten saved-register
slots. Reproduced independently by `lab-exfat/simloop.py`. The copy leg is raw
16-bit (`ldrh`/`strh`) but each element stops at its first NUL.

## 5.6 Still open — and this is the risk

The write-up gives the *shape* of the trigger (`uniname = fp − 560`,
`ip = uniname + 1420`, `num_ext = 67`, 30 bytes/entry, ≥19 arms it) but **not
the exFAT structure that produces it**. The generator and reference blob
(`build-nikem-usb.py`, `simloop.py`, `cave-nikem.bin`) were stripped by
`SANITIZATION.md` ("disk images, compiled payloads"). Rebuilding that
filesystem is the remaining work, and its failure mode is documented as a
**boot loop** at `num_ext = 70`. Nothing has been written to the TV as root,
and no image has been built.

## 5.7 The write-up's ROP gadget does not exist on this kernel — chain retracted

`USB-EXPLOIT.md` §4 names an `ldm ip, {r2,r3,r4,r7,r8,r9,sb,sl,sp,lr,pc}` gadget
at `0xc05455bc`, i.e. the word `e8 9c e7 9c` (`0x9ce7 0x9ce8`). Under the
`+0x40` shift that is `0xc05455fc`, which capstone does decode to exactly that
instruction. **But the surrounding bytes are not code:**

```
0xc05455e0: da9cd99c dc9cdb9c de9cdd9c e09cdf9c e29ce19c e49ce39c e69ce59c e89ce79c
```

an ascending run of UTF-16 units (`0x9cda, 0x9cd9, 0x9cdc, …, 0x9ce6, 0x9ce5,
0x9ce8, 0x9ce7`) — a font / code-point table. Evidence over
`0xc0544000..0xc0546000`:

- **0** ARM function prologues in the whole region
- `cond == AL`: **153/2048** there vs **221/256** in a known code region
- a full-image scan for an `ldm` from an attacker-influenced base (`ip`/`r12`),
  **inside a real function**, loading `r2`,`r3` (the `memcpy` arguments) and
  `pc` returns **nothing**

So the chain, `ip = uniname + 1420`, `uniname = fp − 560`, the cave
destination, `SAVE_IP` and `FAKE_SP` are **not reproducible from published
material**. A run of CJK code points naturally produces small, dense register
lists, and that is how the misread survived several cross-checks; the fatal
signal was that §5.1's slot table (`r4,r5,r6,…`, the post-copy saver's frame)
disagrees with the gadget's list, which should have been treated as a
contradiction rather than reconciled.

**Lesson: verify a named gadget exists as code, inside a function, before
building anything on it.** Address, decode and *context* are three separate
checks.

This does not diminish 5.2 or 5.3: the kernel artifact is byte-identical to the
researched one, and six real code sites confirm the `+0x40` shift. It means the
write-up's *gadget* choice does not apply to `T-NKMAKUC-2743.0` — `cave-nikem.bin`
from upstream would settle it immediately, since the blob contains the real one.

