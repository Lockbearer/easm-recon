"""Offline report contract and export regression tests."""
import csv
import json
from pathlib import Path
from unittest.mock import Mock, patch

from offline import OfflineCase


class Reports(OfflineCase):
    def setUp(self):
        super().setUp()
        self.folder = Path("case")
        self.folder.mkdir()
        self.host = "demo.invalid"

    def render(self):
        from easm import aggregate, report

        report.build_report(self.host, self.folder)
        aggregate.aggregate([self.host], {self.host: self.folder}, ".")
        with open("summary.csv", encoding="utf-8-sig", newline="") as stream:
            row = next(csv.DictReader(stream))
        return row, (self.folder / "report.md").read_text(encoding="utf-8")

    def test_outcomes(self):
        from easm.results import read_result

        data = self.folder / "nuclei.jsonl"
        self.assertEqual(read_result(self.folder, "nuclei").status, "skipped")
        valid = '{"template-id":"example"}'
        for marker, payload, status, count in [
            ("OK", None, "failed", ""), ("OK", " \n", "empty", "0"),
            ("OK", valid, "complete", "1"), ("ERROR", valid, "failed", "1"),
            ("TRUNCATED", "", "timed_out", ""), ("COMPLETE", "", "failed", ""),
            ("OK", "null", "failed", ""), ("OK", valid + "\n{", "partial", "1"),
        ]:
            with self.subTest(marker=marker, status=status):
                (self.folder / "nuclei_status.txt").write_text(marker)
                if payload is not None:
                    data.write_text(payload)
                row, md = self.render()
                self.assertEqual((row["vuln_status"], row["vuln_count"]), (status, count))
                self.assertIn(f"Status: **{status}**", md)
                self.assertEqual("Recorded findings: **0**" in md, count == "0")
                if count:
                    self.assertIn(f"Recorded findings: **{count}**", md)

    def test_invalid_lines_never_echoed(self):
        from easm.results import read_result

        (self.folder / "httpx.jsonl").write_bytes(
            b'\xef\xbb\xbf{"title":"good"}\n\n[]\nPRIVATE_SENTINEL\n{"tech":[1]}\n\xff\n')
        result = read_result(self.folder, "httpx")
        self.assertEqual(result.rows, [{"title": "good"}])
        self.assertEqual([line for line, _ in result.issues], [3, 4, 5, 6])
        row, md = self.render()
        self.assertIn("httpx=partial", row["diagnostics"])
        self.assertIn("httpx=partial", md)
        self.assertNotIn("PRIVATE_SENTINEL", md + str(row) + repr(result.issues))

    def test_subdomain_counts(self):
        from easm.engine import _record_status

        data = self.folder / "subdomains.txt"
        data.write_text("")
        for rc, timeout, expected, count in [(1, False, "failed", ""), (None, True, "timed_out", ""),
                                             (0, False, "empty", "0")]:
            _record_status(self.folder, "subdomains", rc, timeout)
            row, md = self.render()
            self.assertEqual((row["sub_status"], row["sub_count"]), (expected, count))
            self.assertIn(f"Status: **{expected}**", md)

    def test_nonzero_is_not_success(self):
        from easm import tools

        process = Mock(returncode=2)
        process.poll.return_value = 2
        with patch("subprocess.Popen", return_value=process):
            self.assertIsNone(tools.run_streamed(["dummy"], 1, "fake.log"))

    def test_table_and_csv(self):
        server = 'A\\|B\r\nC'
        title = '  ="test",\n\u00d6'
        data = self.folder / "httpx.jsonl"
        raw = json.dumps({"webserver": server, "title": title})
        data.write_text(raw)
        row, _ = self.render()
        self.assertEqual(row["title"], "'" + title)
        self.assertEqual(row["server"], server)
        self.assertIn(r"A\\\|B C", Path("summary.md").read_text(encoding="utf-8"))
        self.assertEqual(raw, data.read_text())

    def test_formula_prefixes_and_unicode(self):
        from easm.aggregate import _write_csv

        values = ["=1", "\t+2", "\ufeff@x", " -1", '\u0130,"value"\nnext']
        rows = [{"v": v} for v in values]
        _write_csv("test.csv", ["v"], rows)
        with open("test.csv", encoding="utf-8-sig", newline="") as stream:
            self.assertEqual([r["v"] for r in csv.DictReader(stream)],
                             ["'" + v for v in values[:-1]] + values[-1:])
        self.assertEqual([r["v"] for r in rows], values)

    def test_malformed_identities_and_unknown_severity(self):
        from easm.results import read_result

        records = [{"template-id": "demo"}, {"template-id": [123]},
                   {"info": {"name": {"test": "demo"}}}, {"template-id": "  "},
                   {"template-id": "ok", "info": {"name": []}}]
        (self.folder / "nuclei.jsonl").write_text("\n".join(map(json.dumps, records)))
        (self.folder / "nuclei_status.txt").write_text("OK")
        result = read_result(self.folder, "nuclei")
        self.assertEqual(result.issues, [(i, "invalid_record") for i in range(2, 6)])
        row, md = self.render()
        self.assertEqual((row["vuln_status"], row["vuln_count"]), ("partial", "1"))
        self.assertIn("Recorded findings: **1**", md)
        self.assertIn("[UNKNOWN] demo", md)
        with open("nuclei.csv", encoding="utf-8-sig", newline="") as stream:
            self.assertEqual([r["severity"] for r in csv.DictReader(stream)], ["unknown"])

    def test_invalid_schema_preserves_good_rows(self):
        from easm.results import read_result

        for source, good, bad in [
            ("httpx", {"status_code": 200}, {"status_code": [200]}),
            ("tlsx", {"tls_version": "demo"}, {"tls_version": {}}),
            ("naabu", {"port": 443}, {"port": 0}),
            ("dns", {"host": self.host}, {"host": 10}),
            ("cdncheck", {"input": self.host}, {"cdn_name": []}),
        ]:
            with self.subTest(source=source):
                rows = [good, bad, {"unrelated": "value"}]
                (self.folder / (source + ".jsonl")).write_text("\n".join(map(json.dumps, rows)))
                (self.folder / (source + "_status.txt")).write_text("OK")
                result = read_result(self.folder, source)
                self.assertEqual(result.status, "partial")
                self.assertEqual(result.rows, [good])
                self.assertEqual([n for n, _ in result.issues], [2, 3])
                (self.folder / (source + ".jsonl")).write_text(json.dumps(bad))
                invalid = read_result(self.folder, source)
                self.assertEqual((invalid.status, invalid.count), ("failed", ""))

    def test_bom_prefixed_input(self):
        rows = [{"input": "other.invalid", "status_code": 404},
                {"input": "\ufeff" + self.host, "status_code": 200}]
        (self.folder / "httpx.jsonl").write_text("\n".join(map(json.dumps, rows)))
        row, _ = self.render()
        self.assertEqual(row["status"], "200")

    def test_empty_process_outcomes_and_no_raw_echo(self):
        from easm import engine

        for rc, text, timeout, expected in [(1, "", False, "failed"),
                                             (None, "", True, "timed_out"),
                                             (0, "PRIVATE_SENTINEL", False, "failed")]:
            with self.subTest(expected=expected), \
                    patch.object(engine.tools, "find_tool", side_effect=[None, "dummy"]), \
                    patch.object(engine.tools, "run", return_value=(rc, text, "", timeout)), \
                    patch.object(engine.portscan, "scan", return_value=[]):
                messages = []
                engine._ports(self.host, self.folder, None, messages.append, [], [])
                row, md = self.render()
                self.assertIn("naabu=" + expected, row["diagnostics"])
                self.assertIn("naabu=" + expected, md)
                self.assertNotIn("PRIVATE_SENTINEL", str(messages) + md + str(row))
