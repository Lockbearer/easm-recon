"""Installer safety checks with inert bytes and in-memory release metadata."""
import hashlib
import io
import json
import runpy
import shutil
import subprocess
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from offline import OfflineCase, SOURCE


class IntegrityTests(OfflineCase):
    def setUp(self):
        super().setUp()
        script = shutil.copyfile(SOURCE.parent / "install.py", self.root / "install.py")
        self.install = runpy.run_path(str(script))["install_pd_tool"]
        self.folder = self.root / "bin"
        self.folder.mkdir()
        self.target = self.folder / ("dummy" + self.install.__globals__["EXE"])
        self.target.write_bytes(b"original")
        self.archive_name = "dummy_test.zip"
        self.make_archive(["dummy"])

    def make_archive(self, names):
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as archive:
            for name in names:
                archive.writestr(name, b"placeholder")
        self.data = data.getvalue()
        self.digest = hashlib.sha256(self.data).hexdigest()
        self.line = self.digest + "  " + self.archive_name

    def attempt(self, manifest):
        assets = [{"name": self.archive_name, "size": len(self.data),
                   "browser_download_url": "archive"}]
        responses = {"archive": self.data}
        if manifest is not None:
            assets.append({"name": "checksums.txt", "browser_download_url": "manifest"})
            responses["manifest"] = manifest.encode()

        def respond(url):
            if url.endswith("/releases/latest"):
                return io.BytesIO(json.dumps({"assets": assets}).encode())
            return io.BytesIO(responses[url])

        with patch.dict(self.install.__globals__, _get=respond), redirect_stdout(io.StringIO()) as log:
            result = self.install("dummy", "test")
        return result, log.getvalue()

    def rejected(self, manifest):
        result, log = self.attempt(manifest)
        self.assertEqual(self.target.read_bytes(), b"original")
        self.assertEqual(list(self.folder.iterdir()), [self.target])
        self.assertIs(result, False)
        self.assertIn("failed", log.lower())
        self.assertNotIn("installed ->", log)

    def test_untrusted_errors_are_not_logged(self):
        def reject(url):
            raise ValueError("PRIVATE_SENTINEL")

        with patch.dict(self.install.__globals__, _get=reject), redirect_stdout(io.StringIO()) as log:
            self.assertFalse(self.install("dummy", "test"))
        self.assertNotIn("PRIVATE_SENTINEL", log.getvalue())
        self.assertIn("failed", log.getvalue())

    def test_untrusted_manifests(self):
        for label, text in {
            "absent": None, "empty": "", "unrelated": self.digest + "  other.zip",
            "suffix": self.line + ".old", "prefix": self.digest + "  old_" + self.archive_name,
            "duplicate": self.line + "\n" + self.line,
            "conflict": self.line + "\nbad  " + self.archive_name,
            "malformed": "z" * 64 + "  " + self.archive_name,
            "short": self.line[1:], "mismatch": "0" * 64 + "  " + self.archive_name,
        }.items():
            with self.subTest(label=label):
                self.target.write_bytes(b"original")
                self.rejected(text)

    def test_exact_entry(self):
        for marker in ("  ", " *"):
            with self.subTest(marker=marker):
                self.target.write_bytes(b"original")
                result, log = self.attempt(self.line + ".old\n" + self.digest.upper()
                                           + marker + self.archive_name + "\n")
                self.assertTrue(result)
                self.assertIn("SHA256 verified", log)
                self.assertEqual(self.target.read_bytes(), b"placeholder")
                self.assertEqual(list(self.folder.iterdir()), [self.target])

    def test_missing_or_ambiguous_payload(self):
        for names in (["notes"], ["dummy", "other/dummy.exe"]):
            with self.subTest(names=names):
                self.make_archive(names)
                self.rejected(self.line)

    def test_corrupt_archive(self):
        self.data = b"invalid"
        self.rejected(hashlib.sha256(self.data).hexdigest() + "  " + self.archive_name)

    def test_interrupted_extraction(self):
        copy = shutil.copyfileobj

        def interrupt(src, dst, *args, **kwargs):
            if not isinstance(src, zipfile.ZipExtFile):
                return copy(src, dst, *args, **kwargs)
            dst.write(b"partial")
            raise OSError("interrupted")

        with patch.object(shutil, "copyfileobj", side_effect=interrupt):
            self.rejected(self.line)

    def test_locked_destination(self):
        with patch("os.replace", side_effect=PermissionError("locked")):
            self.rejected(self.line)


class OutcomeTests(OfflineCase):
    def setUp(self):
        super().setUp()
        script = shutil.copyfile(SOURCE.parent / "install.py", self.root / "install.py")
        self.main = runpy.run_path(str(script))["main"]
        shutil.copyfile(SOURCE.parent / "requirements.txt", self.root / "requirements.txt")
        self.env = self.main.__globals__
        self.python = self.root / "venv" / ("Scripts" if self.env["IS_WIN"] else "bin") / (
            "python" + self.env["EXE"])
        self.python.parent.mkdir(parents=True)
        self.python.touch()

    def simulate(self, outcomes, archive=True, args=()):
        with patch.dict(self.env, PD_TOOLS=["nuclei"], platform_tag=lambda: "test",
                        install_pd_tool=lambda *_: archive), \
                patch("subprocess.run", side_effect=outcomes) as run, \
                patch("sys.argv", ["install.py", *args]), redirect_stdout(io.StringIO()) as log:
            status = self.main()
        return status, log.getvalue(), run.call_count

    def test_child_streams_are_private(self):
        with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 1)) as run, \
                redirect_stdout(io.StringIO()):
            self.assertFalse(self.env["_run_step"]("mock", ["dummy"]))
        for key in ("stdout", "stderr"):
            self.assertEqual(run.call_args.kwargs.get(key), subprocess.DEVNULL)

    def test_failed_package_with_existing_import(self):
        code, log, calls = self.simulate([subprocess.CompletedProcess([], 1),
                                          subprocess.CompletedProcess([], 0)])
        self.assertEqual(code, 1)
        self.assertIn("pip failed", log)
        self.assertEqual(calls, 1)
        self.assertFalse((self.root / "bin" / "python-path.txt").exists())

    def test_failed_archive_blocks_stale_executable(self):
        folder = self.root / "bin"
        folder.mkdir()
        (folder / ("nuclei" + self.env["EXE"])).touch()
        code, log, calls = self.simulate([subprocess.CompletedProcess([], 0)] * 3,
                                         archive=False, args=["--templates"])
        self.assertEqual(code, 1)
        self.assertIn("nuclei: failed", log)
        self.assertIn("templates: skipped", log)
        self.assertEqual(calls, 2)

    def test_success_with_optional_step_skipped(self):
        code, log, _ = self.simulate([subprocess.CompletedProcess([], 0)] * 2)
        self.assertEqual(code, 0)
        self.assertIn("wafw00f: success", log)
        self.assertIn("templates: skipped", log)

    def test_venv_launch_error(self):
        self.python.unlink()
        code, log, _ = self.simulate([PermissionError("private detail")])
        self.assertEqual(code, 1)
        self.assertIn("venv failed", log)
        self.assertNotIn("private detail", log)

    def test_import_failure(self):
        code, log, _ = self.simulate([subprocess.CompletedProcess([], 0),
                                      subprocess.CompletedProcess([], 1)])
        self.assertEqual(code, 1)
        self.assertIn("import failed", log)
        self.assertIn("wafw00f: failed", log)

    def test_optional_step_failure(self):
        code, log, calls = self.simulate([subprocess.CompletedProcess([], rc) for rc in (0, 0, 1)],
                                         args=["--templates"])
        self.assertEqual(code, 1)
        self.assertEqual(calls, 3)
        self.assertIn("templates: failed", log)
