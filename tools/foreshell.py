#!/usr/bin/env python3
"""Run one command through the Q70T's SDB shell-injection foothold.

Usage:
    TV_IP=10.0.0.60 uv run python tools/foreshell.py 'id' [timeout-seconds]

The transport is vendored under ``src/samsung_tv_root``.  Connection setup is
retried because SDB wedges are common; a command is injected only once.  A
callback failure is ambiguous (the TV may already have run the command), so the
old wrapper's blind command re-execution has deliberately been removed.
"""
from __future__ import annotations

import argparse
import math
import os
import re
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from samsung_tv_root.sdb import SdbClient, SdbError, find_sdb  # noqa: E402


def positive_seconds(value: str) -> float:
    try:
        seconds = float(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("timeout must be a number") from error
    if not math.isfinite(seconds) or seconds <= 0:
        raise argparse.ArgumentTypeError("timeout must be greater than zero")
    return seconds


def remote_exit_status(output: str) -> int | None:
    """Return the status from the transport's final ``[exit:N]`` marker."""
    match = re.search(r"(?:^|\n)\[exit:(\d+)\]\s*$", output)
    return int(match.group(1)) if match else None


def tcp_port(value: str) -> int:
    try:
        port = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("port must be an integer") from error
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be between 1 and 65535")
    return port


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", help="command to run on the TV")
    parser.add_argument(
        "timeout",
        nargs="?",
        type=positive_seconds,
        default=30.0,
        help="callback timeout in seconds (default: 30)",
    )
    parser.add_argument(
        "--tv",
        default=os.environ.get("TV_IP", "192.0.2.10"),
        help="TV IPv4 address (default: TV_IP or 192.0.2.10)",
    )
    parser.add_argument(
        "--callback-host",
        default=os.environ.get("HOST_IP") or None,
        help="host address the TV should call back (default: route to TV)",
    )
    parser.add_argument(
        "--bind-host",
        default=os.environ.get("BIND_IP") or None,
        help="local address for the callback listener (default: callback host)",
    )
    parser.add_argument(
        "--callback-port",
        type=tcp_port,
        default=0,
        help="fixed callback port for a narrow firewall rule (default: ephemeral)",
    )
    parser.add_argument(
        "--recover",
        type=int,
        choices=(0, 1, 2),
        default=0,
        help=(
            "re-inject after a refused dispatch only (default: 0). A refused "
            "dispatch never ran the command, so this stays safe; a missing "
            "callback is never retried because the command may have run"
        ),
    )
    parser.add_argument(
        "--probe",
        action="store_true",
        help="run the timing-based injection probe first (consumes 2+ injections)",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="show the local callback listener before injection",
    )
    return parser.parse_args(argv)


def restart_sdb(sdb: Path) -> None:
    """Restart the host daemon; this never re-executes a TV command."""
    for action in ("kill-server", "start-server"):
        try:
            subprocess.run(
                [str(sdb), action],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            pass
        if action == "kill-server":
            time.sleep(2)


def ensure_device(client: SdbClient, sdb: Path) -> None:
    """Connect to an already-safe-to-retry transport, not a command."""
    try:
        client.require_device()
        return
    except SdbError as error:
        last_error: Exception = error

    for attempt in range(3):
        if attempt:
            restart_sdb(sdb)
        deadline = time.monotonic() + 20.0
        while True:
            try:
                client.connect()
            except (OSError, SdbError) as error:
                last_error = error
            try:
                client.require_device()
                return
            except (OSError, SdbError) as error:
                last_error = error
            if time.monotonic() >= deadline:
                break
            time.sleep(2)

    raise SdbError(
        f"cannot connect to {client.serial} after retries: {last_error}"
    )


DISPATCH_REFUSED = re.compile(r"SDB injection exited 1: closed\b")


def injection_not_dispatched(error: SdbError) -> bool:
    """True when the TV closed the shell request: the command never ran.

    sdb prints ``closed`` for a one-shot injection whose session is refused.
    Unlike a missing callback, this cannot mean the command already executed,
    so re-injecting after the documented host-side recovery is safe.
    """
    return DISPATCH_REFUSED.search(str(error)) is not None


def capture_once(
    client: SdbClient, args: argparse.Namespace, on_listening: object
) -> object:
    return client.capture(
        args.command,
        callback_host=args.callback_host,
        bind_host=args.bind_host,
        port=args.callback_port,
        timeout=args.timeout,
        on_listening=on_listening,
    )


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        sdb = find_sdb()
        client = SdbClient(sdb, args.tv, timeout=20)
        ensure_device(client, sdb)
        if args.probe:
            client.require_shell_injection()

        on_listening = None
        if args.verbose:
            def report_listening(callback: str, bind: str, port: int) -> None:
                print(
                    f"callback listener: {bind}:{port} "
                    f"(TV target {callback}:{port})",
                    file=sys.stderr,
                    flush=True,
                )

            on_listening = report_listening

        attempts = 1 + max(0, args.recover)
        for attempt in range(attempts):
            try:
                result = capture_once(client, args, on_listening)
                break
            except SdbError as error:
                if attempt + 1 >= attempts or not injection_not_dispatched(error):
                    raise
                print(
                    f"foreshell: injection {attempt + 1} refused before dispatch "
                    "(sdb wedge); restarting the host daemon",
                    file=sys.stderr,
                    flush=True,
                )
                restart_sdb(sdb)
                ensure_device(client, sdb)
    except (OSError, SdbError) as error:
        print(f"foreshell: {error}", file=sys.stderr)
        return 1

    print(result.output, end="" if result.output.endswith("\n") else "\n")
    status = remote_exit_status(result.output)
    if status is None:
        print(
            "foreshell: callback output has no final [exit:N] marker; "
            "the command may not have completed",
            file=sys.stderr,
        )
        return 1
    return status


if __name__ == "__main__":
    raise SystemExit(main())
