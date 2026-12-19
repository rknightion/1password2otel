"""Offline checks for the macOS example. Run with python3.15 deploy/macos/test_export.py."""

import json
import os
import plistlib
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent


class ExportTest(unittest.TestCase):
    def test_schedule(self):
        job = plistlib.loads((HERE / "local.1password2otel.export.plist").read_bytes())
        self.assertEqual(job["StartCalendarInterval"], {"Hour": 12, "Minute": 0})
        self.assertFalse(job.get("RunAtLoad"))
        self.assertNotIn("StartInterval", job)
        self.assertEqual(job["ProgramArguments"][:4], ["/usr/bin/open", "-g", "-a", "Terminal"])
        self.assertTrue(job["ProgramArguments"][4].endswith("/refresh.command"))

    def test_export(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        home = Path(temp.name)
        for name in ("export-personal.zsh", "refresh.command"):
            shutil.copy2(HERE / name, home)
        remote = home / "poller's catalog"
        remote.mkdir()
        config = {
            "account": "ACCOUNT",
            "vault_id": "TEST_VAULT",
            "ssh_alias": "DEST",
            "remote_dir": str(remote),
            "remote_group": os.getgid(),
        }
        settings = home / "settings.json"
        settings.write_text(json.dumps(config))
        for name, body in {
            "op": """
                touch "$HOME/op-called"
                test -z "$OP_SERVICE_ACCOUNT_TOKEN$OP_CONNECT_HOST$OP_CONNECT_TOKEN" || exit 3
                test "$*" = "item list --vault TEST_VAULT --format json$ACCOUNT_FLAGS" || exit 2
                echo '[{"id":"ITEM","title":"Sample","category":"LOGIN","tags":["example"],
                        "fields":["OMIT"],"vault":{"name":"OMIT"},"urls":["OMIT"]}]'
                exit "$OP_EXIT"
            """,
            "ssh": """
                test "$7" = DEST || exit 2
                if test "$CUT" = yes; then head -c 8 | /bin/sh -c "$8"; else /bin/sh -c "$8"; fi
            """,
        }.items():
            stub = home / name
            stub.write_text("#!/bin/sh\n" + body)
            stub.chmod(0o700)

        def run(*args, op_exit=0, cut="no"):
            env = {
                "HOME": str(home),
                "PATH": f"{home}:/usr/bin:/bin",
                "OP_EXIT": str(op_exit),
                "CUT": cut,
                "ACCOUNT_FLAGS": "" if args else " --account ACCOUNT",
            }
            if not args:
                env.update(
                    OP_SERVICE_ACCOUNT_TOKEN="ignored",
                    OP_CONNECT_HOST="ignored",
                    OP_CONNECT_TOKEN="ignored",
                )
            return subprocess.run(
                args or [home / "refresh.command"],
                check=False,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=10,
            )

        jq = shutil.which("jq")
        assert jq is not None, "jq not found on PATH"
        (home / "jq").symlink_to(jq)
        output = remote / "personal.json"
        stamp = home / "last-export"
        result = run()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            json.loads(output.read_text()),
            [{"id": "ITEM", "title": "Sample", "category": "LOGIN", "tags": ["example"]}],
        )
        self.assertEqual(output.stat().st_mode & 0o777, 0o440)
        self.assertEqual(output.stat().st_gid, os.getgid())
        self.assertEqual(stamp.stat().st_mode & 0o777, 0o600)
        self.assertRegex(stamp.read_text(), r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ success$")
        prior = output.stat().st_ino
        for failure in [{"op_exit": 1}, {"cut": "yes"}]:
            self.assertNotEqual(run(**failure).returncode, 0)
            self.assertEqual(output.stat().st_ino, prior)
            self.assertRegex(stamp.read_text(), r"Z failure$")
            self.assertEqual(list(remote.iterdir()), [output])

        (home / "op-called").unlink()
        for invalid in [
            {"account": " "},
            {"remote_dir": "relative"},
            {"remote_group": 1.5},
        ]:
            settings.write_text(json.dumps(config | invalid))
            self.assertNotEqual(run().returncode, 0)
            self.assertFalse((home / "op-called").exists())
            self.assertEqual(output.stat().st_ino, prior)

        original = home / "1password2otel/catalog"
        original.mkdir(parents=True)
        result = run(home / "export-personal.zsh", "TEST_VAULT", "DEST")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((original / "personal.json").stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
