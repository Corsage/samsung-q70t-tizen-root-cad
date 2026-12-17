# Root on the QN65Q70TAFXZC — run record, 2026-12-16

**Result: root.** The TV opened a shell to the host and in it `id` printed
`uid=0(root) gid=0(root) context="_"`. That is the first root on this TV.
(The upstream author's FXZA was rooted earlier; it is a different set.)

Nothing was written to the TV's storage by the exploit. The root exists in
memory for this boot only.

## What was run

| | |
|---|---|
| Image | `../build/nikem-usb.img`, 79,691,776 B, sha256 `03a937f4e7ac0e19ea5bab06b63ef246c34bd29adca70fcb8e21e7589db0611d` |
| How it was built | Upstream `build-nikem-usb.py`, profile `nikem` (no UEP patch), beacon `10.0.0.72:38000`, p2 holding a proof-only `stage1.sh` (`HANDOFF.md` §2.6) |
| How it was checked | `lab-exfat/verify_trigger.py` 72/72; upstream's simulator on the extracted partition identical to the write-up's recorded output; two builds gave a byte-identical p1 |
| Stick | Lexar, serial `AAZA479EWIPW7QPS`, written by the user with `dd`; `cmp` against the image printed `VERIFIED`; neither partition was mounted on the PC afterwards |
| Procedure | `nc -lv 38000` on the host; TV unplugged 30 s; stick inserted while off; powered on with the remote |

## What was observed

Essential lines of the host's `nc` window, as pasted by the user:

```
Listening on 0.0.0.0 38000
Connection received on 10.0.0.60 45772
KERNEL-STAGE-OK
bash-3.2# id
uid=0(root) gid=0(root) context="_"
```

## What that establishes

1. The TV connected back to `10.0.0.72:38000`. That connection is made by the
   kernel stage's first statement, so the whole chain completed on this TV:
   the overflow, `ffsReadDir`'s success path with `ip = uniname + 1420`, the
   `ldm ip` gadget at `0xc05455bc`, the copy window, the copy into the cave,
   both flushes, and `call_usermodehelper` running a signed `/bin/bash`.
2. `KERNEL-STAGE-OK` is the next statement of that command.
3. `uid=0`, SMACK context `_`: root, unconfined.
4. The prompt is `bash-3.2`. `/bin/bash` on this set is bash 3.2; the
   write-up describes a `bash-4.x` prompt. The stage command runs on both.

The user reported the TV working normally afterwards.

## What it does not establish

* **The uptime at the trigger is unknown.** The `cat /proc/uptime` in the
  transcript never ran: pasted lines arrived joined (`cat /proc/uptimeid`).
* **The second stage had not run when checked.**
  `cat: /opt/usr/share/tvroot/proof.txt: No such file or directory`. The
  stage gives p2 up to 60 s to appear; whether it mounted later is unknown.
  Root does not depend on it.
* **"No kernel fault seen" is weaker than it looks in the transcript.** The
  twenty `dmesg` lines shown are `sdp_alsa_debug:` lines; they matched the
  pattern because `debug:` contains `bug:`. What they do show is that the
  newest matching line is from 41 s after boot, so no `Oops` / `BUG:` /
  paging-request / call-trace line had been logged between then and the
  moment of the command. A silent effect of the 272-byte stack overrun
  (`HANDOFF.md` §5.1) cannot be excluded from this; one run without a
  visible fault is one data point.

## Session notes

* The shell is a raw TCP connection; there is no terminal on the TV's side.
  A command typed on its own line works. Pasting several lines delivered
  them joined onto one line. Send one command per line, or join with `;`.
* The shell is a background `bash -i` holding the socket. Closing `nc`
  ends it. The trigger fires on **every** boot while the stick is in, so
  with a listener up, a root shell arrives at each boot.
* The hijacked thread is parked in `schedule_timeout` forever, holding the
  trigger volume's locks (upstream's design; a clean-return stage
  boot-looped a Q85R). Anything that later touches that volume may hang in
  uninterruptible sleep. For a clean state, reboot without the stick.

## Not done in this run

Persistence, the UEP patch, dropbear, the debloat, and removal of two stray
empty files (`/opt/share/.tvw`, `/opt/usr/share/.tvw`). These are the user's
decisions, from the root shell.

## To get the shell again

Listener up (`nc -lv 38000`), TV off, stick in, TV on. To stop getting it,
take the stick out.
