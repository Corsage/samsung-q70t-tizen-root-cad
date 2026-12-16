# HANDOFF — Samsung QN65Q70TAFXZC (T-NKMAKUC-2743.0) rooting project

State of the work as of 2026-12-16. Written for another agent picking this up
cold. Read `FINDINGS-FXZC.md`, `lab-exfat/ADDRESSES-FXZC.md` and
`DEBLOAT-STATE.md` after this; they hold the detail.

---

## 0. The one-paragraph summary

The TV is debloated, gets its apps (TizenBrew/TizenTube/Twellie/Jellyfin/Plex),
and has TV Plus removed and IPTV set as the default — all from a **userland
boot hook that runs after every power-on without root**. **Kernel root is NOT
achieved, and is currently believed not reachable on this firmware with the
tooling that exists.** The exFAT overflow primitive is real and verified on
this TV's own exFAT module, but the chain built on top of it depends on a
`ldm ip` — a gadget that, in this specific kernel image, is **a CJK font
code-point table, not code**. That retraction is solid: 0 prologues in the
region, 0 valid `ldm`-from-`ip` in real code across the whole 7 MB image.

The remaining unsolved work is **designing a pivot for this kernel** or
finding a different primitive — a research problem, not a build step.

---

## 1. Device and environment

| | |
|---|---|
| TV | Samsung **QN65Q70TAFXZC**, 10.0.0.60, platform `20_NIKEM_QTV` |
| Firmware | `T-NKMAKUC-2743.0`, Tizen 6.0, Linux 4.1.10, ARMv7 |
| Host | 10.0.0.72 (this machine) |
| sdb | **works now**: `sdb connect 10.0.0.60:26101` → `QN65Q70TAFXZC` attached |
| Shell | `tools/foreshell.py --callback-port 38000 '<cmd>' <secs>`; UFW allow from 10.0.0.60 |
| USB stick | `/dev/sda` Lexar 8,017,412,096 B — **empty** exFAT labelled `TVROOT`, NOT written by this work |
| Firmware archive | `/home/jchowdhary/Downloads/T-NKMAKUC.zip` (1.6 GB, sha256 `adea1c26…`) |

No root on the TV has ever been obtained by this project. No image was
`dd`'d. The stick is untouched.

---

## 2. What is DONE (do not redo)

### 2.1 Debloat — works, persists, no root
* `persistent-hook/debloat.sh` v9 deployed; a boot hook sourced from
  `/etc/profile.d` runs at **uptime ~0.74 s as root** (`uid=0`, SMACK `_`).
  Verified across stick-free cold boots.
* 11 units masked, 6 stopped, packages held: `org.tizen.ambientapp org.tizen.hbbtv`.
* AirPlay **kept enabled** (user choice). OTA/background-update disabled.
* Apps installed: **TizenBrew, TizenTube, Twellie, Jellyfin, Plex**.
  TV Plus removed; IPTV set default on Live TV.
* The user must still add Twizen inside TizenBrew (`@jjg0/twizen`) — manual step.
* Backup of the original: `persistent-hook/debloat.sh.bak-v9`.

### 2.2 TEE decryption — proven and reusable
* `tools/tee-client/` (C#, **must target `netcoreapp3.0`** — the TV has no .NET 8,
  an 8.0 build exits silently) decrypts firmware sections through the TV's own
  TrustZone TA as `uid 5001`, no capabilities. Installed as `org.tvroot6.tee`.
* Output **must** go under `/opt/usr/home/owner/share/tmp/sdk_tools/profctl/`
  or `sdb pull` refuses it. `sdb pull` whitelist is that directory only.
* This is how the kernel was exfiltrated, and it is reusable on future builds.

### 2.3 Kernel recovery — re-done this session
The decrypted kernel was in `/tmp` and lost to session cleanup; it has been
recovered again from the TV's `profctl_teesection.log` and stored durably at
`backups/artifacts/uImage-2743.bin`:

```
uImage-2743.bin   7,041,280 B   sha256 72b2673e1e7b200cd3640a929e52609548e6e2e36e6d09923589d9cc6cf56453
exfat_core.ko        65,198 B   sha256 9905f0dd05deac7431b4e004288e9960ad6150a1f0959ea0506cc20ccc763d48
```

`lab-exfat/selfcheck.py` now looks in `backups/artifacts/` first (falls back
to `/tmp`). It currently exits 0 with **ALL CHECKS PASS**.

### 2.4 Verified analysis (reproducible)
See `lab-exfat/ADDRESSES-FXZC.md` for the full derivation and code:

1. **+0x40 erratum** — the doc's address table is uniformly off by the 64-byte
   u-boot header. Corrected values, each confirmed inside a real function:
   copy window `0xc010f464`, `memcpy` `0xc020b160`, `v7_coherent_kern_range`
   `0xc001d848`, `call_usermodehelper` `0xc003b8bc`, saver `0xc04b3610`,
   flush wrapper `0xc001292c`, UEP gate `0xc01de048` (shift only — **don't patch**).
2. **The cave** — 3240 zero bytes at `0xc0008398..0xc0009040`. Writing past
   `0xc0009040` corrupts real functions.
3. **The overflow** — `exfat_get_uni_name_from_ext_entry` @ module `0x1bc4`:
   `0x1c4c mla r5,r3(#0x1e),r5,r4` / `0x1c50 sub r5,r5,#0x1e` → `n-1`
   iterations, 30 B each, `num_ext=67` → **1980 bytes**, all ten saved-register
   slots. `num_ext >= 19` arms it; **`num_ext = 70` boot-looped the reference TV**.
   The copy is raw 16-bit (`ldrh`/`strh`) but **each element stops at its first
   NUL** (a payload word with a zero half truncates the element).
4. **Entry-set checksum** — `calc_checksum_1byte` @ `0x2d44`, rotate-right-1
   + byte; without it the vulnerable path never runs.

---

## 3. What is WRONG / RETRACTED (do not rebuild on these)

### 3.1 The ROP chain — the gadget does not exist
The write-up's `ldm ip,{r2,r3,r4,r7,r8,r9,sb,sl,sp,lr,pc}` at `0xc05455bc`
is the UTF-16 code point `0x9ce7 0x9ce8` inside an ascending **font
code-point table** (`0x9cda, 0x9cd9, 0x9cdc … 0x9ce6, 0x9ce5, 0x9ce8, 0x9ce7`).
Tests: **0** function prologues in `0xc0544000..0xc0546000`; `cond==AL`
153/2048 there vs 221/256 in real code; a full-image scan for an `ldm` from a
controllable base, inside a real function, loading `r2,r3,pc` returns **0**.

Therefore these are **VOID**: the gadget, `ip = uniname + 1420`, `DEST`,
`FAKE_SP`, `SAVE_IP` (as derived from the doc), and the whole injection layout.

### 3.2 Also retracted (incidental findings to not repeat)
* A `ldm r4` variant and an `r4`-anchored pivot were searched for — **do not
  exist** (`ldm r4,{...}` in `c0540000..c0545800`: 0).
* The headerless-convention numbers `0xc0008398 / 0xc0008d40 / 0xc0008e40` were
  a misread of the doc page offset; the `+0x40`-convention constants above
  are the verified ones.
* `lab-exfat/ADDRESSES-FXZC.md` §5 "what would unblock this" still mentions
  `cave-nikem.bin` from upstream as the fast path — see §4.1: it was obtained
  and it **does not** restore the chain on this build.

### 3.3 The upstream NikeM profile is not validated for this build
`gtalusan/samsung-tv-usb-root` @ `f05e9574b2` ships a `nikem` profile. Its
numbers are **NikeL `T-NKLAKUC` 2740.1** (`QN43Q60TBFXZA`), which upstream's own
`docs/FIRMWARE-COMPATIBILITY.md` classifies **"Vulnerable, chain incomplete"**
— and it lists **no** NikeM 2743.x row. Concretely: their `ldm_ip`
(`0xc05455bc`) is the font-table word; `build_cave_blob.py`'s `nikem` profile
has **no zero-halfword guard** and its control frame truncates `r4`/`sp`/`pc`
at a zero halfword (a defect reproducible on any kernel — the sibling
`build_kernel_stage.py` *does* have the guard). Treat that repo as
method-and-trigger reference, **not** as a validated chain for `T-NKMAKUC-2743.0`.

What the upstream tooling **was** good for: validating the trigger. Its
`mk_trigger.py` + `simloop.py` reproduce our 1980 B / 66-iteration / ten-slots
result exactly.

---

## 4. Where the root effort stands

### 4.1 What was tried and failed
* The write-up chain (inline addresses from `USB-EXPLOIT.md` §4) → gadget is data.
* Upstream NikeM profile → same gadget; plus a zero-halfword truncation in its
  control frame; plus upstream declares the profile chain-incomplete.
* `ldm r4`-anchored variants, and any in-code `ldm` from a controllable base →
  none exist.
* Static call-graph / `kallsyms` / `System.map` → the image is stripped; every
  `bl` is `0xebfffffe`, zero `R_ARM_CALL` relocs. No symbol source on the TV.
* `dd`/flash of unvalidated images — **refused on purpose**; `num_ext=70` bricked
  a reference TV's boot.

### 4.2 The genuinely open problem
**A pivot for this kernel.** The primitive writes an attacker-controlled
16-bit stream over the saved registers of `ffsReadDir`'s frame. Getting control
needs an instruction that loads `pc` (and the `memcpy` args) from a
attacker-influenced base, **in real code** — and the census says none exists
at the addresses anyone has published. Options, in rough order of promise:

1. **Different pivot class** — not `ldm from ip`. Any gadget that reaches a
   branch through a controlled register (e.g. `bx`/`blx`-loaded, `ldr pc`
   from a controlled spill, a `pop {pc}`-style transfer) would work if the
   overflow can reach the stack slot it reads. Search the whole image for
   `ldr pc, [...]` / `bx rN` where `rN` is caller-saved and spilled.
2. **A different bug** in the same driver, or a different surface entirely
   (the TV is reachable over sdb as `uid 901(sdk)`, and there is the Remote
   PC / CIFS path that other Q70T owners reached `uid 0` through — untested on
   this set).
3. **A second kernel image** — the kernel artifact is byte-identical to the
   researched one, but a *future* firmware might move the gadget into real
   code. Do not OTA-update on purpose; keep the archive around.

### 4.3 The realistic fallback
Everything the user actually wanted (debloat, apps, TV Plus gone, IPTV
default) **already works without root** through the boot hook. Root would add
`fire-uep.sh` (root SSH, unsigned binaries) and the ability to write to a
read-only rootfs — nice, not required for the stated goals.

---

## 5. File map

```
HANDOFF.md                          ← this file
FINDINGS-FXZC.md                    §5.1–5.7: FXZC specifics, +0x40 erratum,
                                      the retraction, TEE recovery
lab-exfat/ADDRESSES-FXZC.md         verified constants + the two retractions
lab-exfat/simloop.py                models the driver loop; asserts span(67)=1980
lab-exfat/exfatgen.py               builds a checksum-valid exFAT image
lab-exfat/selfcheck.py              8 checks; exits 0; artifacts now in backups/
backups/artifacts/uImage-2743.bin   the decrypted kernel (restored 2026-12-16)
backups/artifacts/exfat_core.ko     the exFAT module
backups/artifacts/toc.bin           decrypted TOC (3984 B)
backups/cert-password.txt           tizen signing password (mode 600)
backups/duid.txt                    TV DUID
backups/applist-*.txt               app inventory before/after phases
persistent-hook/debloat.sh          the deployed boot hook (v9)
persistent-hook/debloat.sh.bak-v9   prior version
tools/tee-client/                   the TEE decrypt client (netcoreapp3.0)
tools/foreshell.py                  sdb → callback shell foothold
USB-EXPLOIT.md                      the original research write-up (source of
                                      the retracted gadget)
DEBLOAT-STATE.md                    what is deployed, how to undo it
```

Not in repo (lost to `/tmp` cleanup, re-obtainable):
`/tmp/gt-tvroot` = `git clone https://github.com/gtalusan/samsung-tv-usb-root`
(commit `f05e9574b2`); `/tmp/arm-tc` = xPack `arm-none-eabi-gcc` 13.2.1
(assembler for the stage); `/tmp/venv-cs` = `capstone 5.0.7` venv.

---

## 6. First things to verify when you pick this up

```sh
cd .../samsung-q70t-tizen-root
/tmp/venv-cs/bin/python lab-exfat/selfcheck.py    # must print ALL CHECKS PASS
sdb connect 10.0.0.60:26101 && sdb devices         # must show QN65Q70TAFXZC
sha256sum backups/artifacts/uImage-2743.bin        # 72b2673e…6453
```

If the kernel artifact is missing from `backups/artifacts/`, re-pull it:
`sdb pull /opt/usr/home/owner/share/tmp/sdk_tools/profctl/profctl_teesection.log <dest>`
(the TV's TEE log is still there) — or re-decrypt from
`/home/jchowdhary/Downloads/T-NKMAKUC.zip` via `tools/tee-client/`.

## 7. Housekeeping owed
* Remove the UFW allow rule for port 38000 when done with sdb.
* The user must add Twizen inside TizenBrew (`@jjg0/twizen`).
* `sdb` server: `sdb kill-server` leaves the TV connection clean.
* Nothing was written to `/dev/sda`; the stick is still blank.
