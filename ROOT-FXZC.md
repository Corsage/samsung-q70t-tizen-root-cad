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
   write-up describes a `bash-4.x` prompt, though the author's
   `docs/loopback-uep.md` shows `bash-3.2#` as well. The stage command runs
   on both.

The user reported the TV working normally afterwards.

## What was checked afterwards (uptime 1014 s)

Run by the user in the root shell, one command per line:

```
1014.22 3328.13                                   <- /proc/uptime
ls: cannot access /opt/usr/share/tvroot/: No such file or directory
/opt/media/:
USBDriveA1
USBDriveA2
head: cannot open `/opt/usr/share/tvroot/proof.txt' for reading: No such file or directory

dmesg | grep -E "Oops|kernel BUG|Unable to handle|Internal error|Call trace|corrupt" | grep -v _debug: | tail -15
                                                   <- no output

rm -f /opt/share/.tvw /opt/usr/share/.tvw; echo cleaned
cleaned
```

* **No kernel fault line in the whole log.** With a pattern that cannot
  match `debug:`, there is no `Oops`, `kernel BUG`, `Unable to handle`,
  `Internal error`, `Call trace` or `corrupt` line at all, 17 minutes after
  boot. The strongest evidence so far that this run's 272-byte stack overrun
  hit nothing that mattered. It is still one boot.
* **Both partitions are mounted**: `USBDriveA1` and `USBDriveA2` (which is
  which was not determined).
* **The second stage did not run, and the reason is established** (below):
  bash's expansion of the stage's search pattern reads the trigger volume's
  root directory, which the parked thread holds locked. **On this TV the
  upstream way of running a p2 script does not work as built**; scripts have
  to be brought in another way.
* The two stray files are removed.

### Why the second stage did not run (established from the root shell)

The stage's search is `ls /opt/media/*/stage1.sh`. Three processes still
carry the stage's command line:

```
1937  ppid 1     state S   <- the helper bash -c, waiting for a child
1964  ppid 1937  state S   <- a fork, in a restarted wait for a child
1969  ppid 1964  state D   <- a fork of that, in uninterruptible sleep
```

1969 has not run `ls` yet (a process that has shows that program's name).
What bash does in that fork first is expand `/opt/media/*/stage1.sh`, and
expanding `*` means reading every directory that matches, one of which is
the trigger volume's root. Two of 1969's syscall arguments are `0x68732e`
and `0xa`: the bytes `.sh`, and 10, the length of `stage1.sh`.

`iterate_dir` takes the directory's `i_mutex` and the parked thread never
releases it, so that read does not return. Two TV services were in
uninterruptible sleep at the same moment, `/usr/bin/storaged` and
`/usr/bin/media-server`, which is what touching the volume does to them.

What this kernel does not expose, so nobody tries again: `/proc/<pid>/wchan`,
`/proc/<pid>/stack`, `/proc/<pid>/task/<tid>/children`. `/proc/<pid>/syscall`
exists.

Also in state `D` at that moment, cause not determined (this TV's idle state
was never recorded): `org.tizen.easysetup-daemon`,
`com.samsung.tv.dotnet-policy-check`, `/usr/bin/sfpmd`, `/usr/bin/kfactoryd`,
and several kernel threads.

**The write-up author's own notes say the same, from his TV.**
`docs/loopback-uep.md`: "The parked thread holds the loop device and the
exFAT superblock until reboot". `docs/uep-bypass.md`: "storaged serializes
p1/p2 mounts so the stage self-mounts p2 (`mount -t vfat /dev/sda2
/tmp/p2`); the ~60 s kernel-stage shell window is the storage timeout
tearing down the hijacked mount's session." So the stage in upstream's
builder, which waits on `/opt/media/*/stage1.sh`, is evidently his earlier
one; his later procedure mounts p2 itself. (Those notes also show a
`bash-3.2#` prompt.)

Where this TV differs from his notes: the shell was still alive 17 minutes
in. Here `storaged` is blocked in uninterruptible sleep rather than timing
out, so nothing tore the session down.

## Session notes

* The shell is a raw TCP connection; there is no terminal on the TV's side.
  A command typed on its own line works. Pasting several lines delivered
  them joined onto one line. The evidence fits "a carriage return ends a
  line, a line feed does not", but that is an inference from one paste, not
  something tested. Send one command per line, or join with `;`.
* The second stage's route for scripts (`ls /opt/media/*/stage1.sh`) does
  not work on this TV (above). To run a longer script as root, put it on the
  TV another way and evaluate its text: `bash -c "$(cat FILE)"`. The
  foothold's `sdb push` to `/home/owner/share/tmp/sdk_tools/` writes to
  persistent storage and does not use the callback port, so it *should* work
  while `nc` holds 38000. Not yet tried.
* The shell is a background `bash -i` holding the socket. Closing `nc`
  ends it. The trigger fires on **every** boot while the stick is in, so
  with a listener up, a root shell arrives at each boot.
* **Anything that reads the trigger volume's root directory blocks until
  reboot.** That includes a shell glob under `/opt/media/*/`. `storaged` and
  `media-server` are blocked this way for the rest of the boot, so another
  USB drive and the TV's own "remove USB" action are *expected* to hang too
  (inferred from `storaged`'s state; neither was tried). Don't browse the
  stick on the TV. For a clean state, reboot without the stick.
* The hijacked thread is parked in `schedule_timeout` forever (upstream's
  design; a clean-return stage boot-looped a Q85R).

## Not done in this run

Persistence, the UEP patch, dropbear, the debloat. These are the user's
decisions, from the root shell. (The two stray empty files were removed.)

## To get the shell again

Listener up (`nc -lv 38000`), TV off, stick in, TV on. To stop getting it,
take the stick out.
