import io
import json
import socket
import subprocess
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from offline import OfflineCase


class IsolationTests(OfflineCase):
    def test_project_and_home_are_temporary(self):
        from easm import tools

        self.assertEqual(Path(tools.ROOT), self.root)
        self.assertEqual(Path.home(), self.root / "test home")
        self.assertEqual(Path.cwd(), self.root)

    def test_external_calls_are_blocked(self):
        for call, args in [(socket.getaddrinfo, ("fixture.invalid", 0)),
                           (socket.socket, ()), (subprocess.run, (["dummy"],))]:
            with self.assertRaisesRegex(AssertionError, "Blocked external call"):
                call(*args)
        self.assertEqual(self.attempts, ["socket.getaddrinfo", "socket.socket", "subprocess.Popen"])
        self.attempts.clear()


class InterfaceTests(OfflineCase):
    def test_help(self):
        from easm import cli

        with redirect_stdout(io.StringIO()) as out, self.assertRaises(SystemExit) as exit_info:
            cli.main(["--help"])
        self.assertEqual(exit_info.exception.code, 0)
        for token in ("usage: easm", "target", "--version", "--profile"):
            self.assertIn(token, out.getvalue())

    def test_version(self):
        from easm import cli, __version__

        with redirect_stdout(io.StringIO()) as out, self.assertRaises(SystemExit) as exit_info:
            cli.main(["--version"])
        self.assertEqual(exit_info.exception.code, 0)
        self.assertEqual(out.getvalue().strip(), "easm-recon " + __version__)

    def test_invalid_input(self):
        from easm import cli

        with redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.main(["bad input"]), 2)
        self.assertIn("Invalid target", err.getvalue())

    def test_configuration_layers(self):
        user = Path.home() / ".easm"
        user.mkdir()
        project = {"flags": {"sample": ["project"], "other": ["retained"]}}
        personal = {"flags": {"sample": ["user"]}, "profiles": {"demo": {"sample": ["profile"]}}}
        for base, config in [(self.root, project), (user, personal)]:
            (base / "config.json").write_text(json.dumps(config), encoding="utf-8")
        from easm.config import flags_for

        self.assertEqual(flags_for("other"), ["retained"])
        self.assertEqual(flags_for("sample"), ["user"])
        self.assertEqual(flags_for("sample", "demo", ["extra"]), ["profile", "extra"])
        self.assertEqual(flags_for("sample", "demo"), ["profile"])


class ReportTests(OfflineCase):
    def test_synthetic_reports(self):
        from easm import aggregate, report

        host = "fixture.invalid"
        folder = Path("sample")
        folder.mkdir()
        record = {"input": host, "url": "https://" + host, "status_code": 200,
                  "title": "Örnek, CSV", "a": ["192.0.2.1"]}
        (folder / "httpx.jsonl").write_text(json.dumps(record), encoding="utf-8")
        snapshots = Path(__file__).resolve().parent / "snapshots"
        for _ in range(2):
            report.build_report(host, "sample")
            aggregate.aggregate([host], {host: "sample"}, ".")
            for path, name in [(folder / "report.md", "single.md"), (Path("report.md"), "batch.md"),
                               (Path("summary.csv"), "summary.csv")]:
                with self.subTest(snapshot=name):
                    self.assertEqual(path.read_text(encoding="utf-8-sig"),
                                     (snapshots / name).read_text(encoding="utf-8"))
