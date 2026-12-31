"""Exercise CLI reporting with a fake producer in the isolated project."""
import io
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from offline import OfflineCase


class ExitTests(OfflineCase):
    def invoke(self, args):
        from easm import cli

        def synthetic(host, folder, opts, echo=print):
            if host == "error.invalid":
                raise OSError("PRIVATE_SENTINEL")
            root = Path(folder)
            root.mkdir(parents=True, exist_ok=True)
            if host == "missing.invalid":
                return folder
            (root / "report.md").write_text("synthetic", encoding="utf-8")
            samples = {"blank.invalid": b" \n", "empty.invalid": b"", "bad.invalid": b"\xff"}
            if host in samples:
                (root / "report.md").write_bytes(samples[host])
            for source in ("dns", "httpx"):
                (root / (source + ".jsonl")).write_text('{"host":"demo.invalid"}')
                marker = "TRUNCATED" if host == "partial.invalid" else "OK"
                (root / (source + "_status.txt")).write_text(marker)
            return folder

        with patch.object(cli.engine, "scan_host", side_effect=synthetic), \
                redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            code = cli.main(args)
        self.assertNotIn("PRIVATE_SENTINEL", out.getvalue() + err.getvalue())
        return code

    def batch(self, content):
        Path("cases.txt").write_text(content)
        return self.invoke(["cases.txt"])

    def test_complete(self):
        self.assertEqual(self.invoke(["ok.invalid"]), 0)

    def test_partial(self):
        self.assertEqual(self.invoke(["partial.invalid"]), 3)

    def test_missing_report(self):
        self.assertEqual(self.invoke(["missing.invalid"]), 1)

    def test_fatal_error(self):
        self.assertEqual(self.invoke(["error.invalid"]), 1)

    def test_empty_list(self):
        self.assertEqual(self.batch("# empty"), 2)

    def test_all_failed(self):
        self.assertEqual(self.batch("error.invalid"), 1)

    def test_mixed_batch(self):
        self.assertEqual(self.batch("ok.invalid\nerror.invalid"), 3)

    def test_partially_valid_list(self):
        self.assertEqual(self.batch("ok.invalid\nbad input"), 3)

    def test_incomplete_batch(self):
        self.assertEqual(self.batch("partial.invalid"), 3)

    def test_complete_batch(self):
        self.assertEqual(self.batch("ok.invalid"), 0)

    def test_unusable_reports(self):
        for host in ("blank.invalid", "empty.invalid", "bad.invalid"):
            with self.subTest(host=host):
                self.assertEqual(self.invoke([host]), 1)
                self.assertEqual(self.batch(host), 1)
                self.assertEqual(self.batch(host + "\nok.invalid"), 3)

    def test_missing_optional_results(self):
        for flag in ("--ports", "--subs", "--nuclei"):
            with self.subTest(flag=flag):
                self.assertEqual(self.invoke(["ok.invalid", flag]), 3)

    def test_legacy_batch_api(self):
        from easm import batch

        with patch.object(batch, "run_batch", return_value=("sample", 3)):
            self.assertEqual(batch.scan_list("cases.txt", {}), "sample")
        with patch.object(batch, "run_batch", return_value=(None, 2)):
            self.assertIsNone(batch.scan_list("cases.txt", {}))
