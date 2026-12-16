"""Offline regression tests for the SDB foothold tooling.

Run from the repository root:
    python3 -m unittest discover -s tests -p 'test_*.py' -v
"""
from __future__ import annotations

import base64
import contextlib
import importlib.util
import io
import os
from pathlib import Path, PurePosixPath
import re
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from samsung_tv_root.sdb import (  # noqa: E402
    SDB_APPINSTALL_MAX_SAFE_BYTES,
    CaptureResult,
    SdbClient,
    SdbError,
    build_shell_injection,
    find_sdb,
)


def load_foreshell():
    spec = importlib.util.spec_from_file_location(
        "foreshell", ROOT / "tools" / "foreshell.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


foreshell = load_foreshell()


class InjectionTests(unittest.TestCase):
    def test_shell_injection_round_trip(self) -> None:
        injection = build_shell_injection("id; uname -a", gate_token="1234abcd")
        encoded = injection.split("%s${IFS}", 1)[1].split("|base64", 1)[0]
        script = base64.b64decode(encoded).decode("utf-8")
        self.assertEqual(
            script,
            "/bin/mkdir /tmp/s-1234abcd 2>/dev/null&&{ id; uname -a;}",
        )

    def test_shell_injection_has_no_literal_space(self) -> None:
        self.assertNotIn(" ", build_shell_injection("printf ok", gate_token="ab"))

    def test_oversized_injection_is_rejected_before_sdb_runs(self) -> None:
        client = SdbClient(Path("sdb"), "192.0.2.50")
        with mock.patch.object(
            client,
            "run",
            side_effect=AssertionError("oversized injection must not run"),
        ):
            with self.assertRaisesRegex(SdbError, "maximum safe size is 510"):
                client.inject("x" * 1000)
        self.assertEqual(SDB_APPINSTALL_MAX_SAFE_BYTES, 510)

    def test_find_sdb_honours_sdb_environment(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory) / "sdb"
            executable.write_text("#!/bin/sh\n", encoding="utf-8")
            executable.chmod(0o755)
            with mock.patch.dict(os.environ, {"SDB": str(executable)}):
                self.assertEqual(find_sdb(), executable.resolve())


class CaptureTests(unittest.TestCase):
    def test_capture_uses_loopback_callback(self) -> None:
        client = SdbClient(Path("sdb"), "192.0.2.50")

        def inject(command: str, **kwargs) -> subprocess.CompletedProcess[str]:
            match = re.search(r"/dev/tcp/127\.0\.0\.1/(\d+)", command)
            self.assertIsNotNone(match)
            with socket.create_connection(
                ("127.0.0.1", int(match.group(1))), timeout=1
            ) as peer:
                peer.sendall(b"uid=901(sdk)\n[exit:0]\n")
            return subprocess.CompletedProcess(("sdb",), 1, "", "closed\n")

        with mock.patch.object(client, "inject", side_effect=inject):
            result = client.capture(
                "id",
                callback_host="127.0.0.1",
                bind_host="127.0.0.1",
                timeout=1,
            )

        self.assertEqual(result.output, "uid=901(sdk)\n[exit:0]\n")
        self.assertEqual(result.transport_returncode, 1)

    def test_capture_stages_oversized_command(self) -> None:
        client = SdbClient(Path("sdb"), "192.0.2.50")
        staged: dict[str, object] = {}

        def push(local_path: Path, remote_path: PurePosixPath) -> None:
            staged["script"] = local_path.read_text(encoding="utf-8")
            staged["remote_path"] = remote_path

        def inject(command: str, **kwargs) -> subprocess.CompletedProcess[str]:
            staged["launch"] = command
            match = re.search(
                r"/dev/tcp/127\.0\.0\.1/(\d+)", str(staged["script"])
            )
            self.assertIsNotNone(match)
            with socket.create_connection(
                ("127.0.0.1", int(match.group(1))), timeout=1
            ) as peer:
                peer.sendall(b"staged\n[exit:0]\n")
            return subprocess.CompletedProcess(("sdb",), 0, "", "")

        with (
            mock.patch.object(client, "push", side_effect=push),
            mock.patch.object(client, "inject", side_effect=inject),
        ):
            result = client.capture(
                "printf '" + "x" * 1000 + "'",
                callback_host="127.0.0.1",
                bind_host="127.0.0.1",
                timeout=1,
            )

        self.assertEqual(result.output, "staged\n[exit:0]\n")
        self.assertTrue(str(staged["launch"]).startswith(". "))
        self.assertIsInstance(staged["remote_path"], PurePosixPath)


class WrapperTests(unittest.TestCase):
    def test_remote_exit_status_is_propagated(self) -> None:
        class CompletedClient:
            serial = "192.0.2.50:26101"

            def require_device(self) -> None:
                return None

            def capture(self, *args, **kwargs) -> CaptureResult:
                return CaptureResult("probe failed\n[exit:7]\n", 1)

        stdout = io.StringIO()
        with (
            mock.patch.object(foreshell, "find_sdb", return_value=Path("sdb")),
            mock.patch.object(
                foreshell, "SdbClient", return_value=CompletedClient()
            ),
            contextlib.redirect_stdout(stdout),
        ):
            result = foreshell.main(["probe", "1"])

        self.assertEqual(result, 7)
        self.assertIn("probe failed", stdout.getvalue())

    def test_missing_exit_marker_is_a_failure(self) -> None:
        self.assertIsNone(foreshell.remote_exit_status("output without a marker"))
        self.assertEqual(foreshell.remote_exit_status("ok\n[exit:0]\n"), 0)
        self.assertEqual(foreshell.remote_exit_status("bad\n[exit:127]\n"), 127)

    def test_failed_capture_is_not_reexecuted(self) -> None:
        class FailingClient:
            def __init__(self) -> None:
                self.capture_calls = 0
                self.serial = "192.0.2.50:26101"

            def require_device(self) -> None:
                return None

            def capture(self, *args, **kwargs):
                self.capture_calls += 1
                raise SdbError("ambiguous callback failure")

        client = FailingClient()
        stderr = io.StringIO()
        with (
            mock.patch.object(foreshell, "find_sdb", return_value=Path("sdb")),
            mock.patch.object(foreshell, "SdbClient", return_value=client),
            contextlib.redirect_stderr(stderr),
        ):
            result = foreshell.main(["id", "1"])

        self.assertEqual(result, 1)
        self.assertEqual(client.capture_calls, 1)
        self.assertIn("ambiguous callback failure", stderr.getvalue())

    def test_refused_dispatch_is_recovered(self) -> None:
        refused = SdbError(
            "TV did not connect to callback 192.0.2.10:38000 within 15s; "
            "listener 192.0.2.10:38000 was active and SDB injection exited 1: "
            "closed. Check the inbound firewall, callback route, and Developer "
            "Mode host IP."
        )

        class WedgedClient:
            def __init__(self) -> None:
                self.capture_calls = 0
                self.serial = "192.0.2.50:26101"

            def require_device(self) -> None:
                return None

            def capture(self, *args, **kwargs) -> CaptureResult:
                self.capture_calls += 1
                if self.capture_calls == 1:
                    raise refused
                return CaptureResult("ok\n[exit:0]\n", 1)

        client = WedgedClient()
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(foreshell, "find_sdb", return_value=Path("sdb")),
            mock.patch.object(foreshell, "SdbClient", return_value=client),
            mock.patch.object(foreshell, "restart_sdb") as restart,
            mock.patch.object(foreshell, "ensure_device"),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            result = foreshell.main(["id", "1", "--recover", "1"])

        self.assertEqual(result, 0)
        self.assertEqual(client.capture_calls, 2)
        self.assertEqual(restart.call_count, 1)
        self.assertIn("ok", stdout.getvalue())

    def test_refused_dispatch_is_not_retried_without_flag(self) -> None:
        refused = SdbError("listener active and SDB injection exited 1: closed.")

        class WedgedClient:
            def __init__(self) -> None:
                self.capture_calls = 0

            def require_device(self) -> None:
                return None

            def capture(self, *args, **kwargs):
                self.capture_calls += 1
                raise refused

        client = WedgedClient()
        with (
            mock.patch.object(foreshell, "find_sdb", return_value=Path("sdb")),
            mock.patch.object(foreshell, "SdbClient", return_value=client),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            result = foreshell.main(["id", "1"])

        self.assertEqual(result, 1)
        self.assertEqual(client.capture_calls, 1)

    def test_missing_callback_carries_closed_hint_is_still_ambiguous(self) -> None:
        # The transport's firewall hint also mentions "closed" wording; only an
        # explicit refused dispatch may be re-injected.
        ambiguous = SdbError(
            "TV did not connect to callback; SDB injection was still running"
        )
        self.assertFalse(foreshell.injection_not_dispatched(ambiguous))
        self.assertTrue(
            foreshell.injection_not_dispatched(
                SdbError("listener was active and SDB injection exited 1: closed.")
            )
        )

    def test_legacy_wrapper_help(self) -> None:
        result = subprocess.run(
            [sys.executable, str(ROOT / "tvroot-app" / "foreshell.py"), "--help"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("SDB shell-injection foothold", result.stdout)


if __name__ == "__main__":
    unittest.main()
