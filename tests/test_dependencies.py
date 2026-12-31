"""Offline dependency contracts with simulated processes and synthetic records."""
import io
import json
import runpy
import shutil
import subprocess
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from offline import OfflineCase, SOURCE


class DependencyTests(OfflineCase):
    def setUp(self):
        super().setUp()
        self.spec = self.root / "requirements.txt"
        shutil.copyfile(SOURCE.parent / self.spec.name, self.spec)
        script = shutil.copyfile(SOURCE.parent / "install.py", self.root / "install.py")
        self.module = runpy.run_path(str(script))
        self.install = self.module["install_wafw00f"]

    def test_runtime_contract(self):
        (self.root / "bin").mkdir()
        python = self.root / "venv" / ("Scripts" if self.module["IS_WIN"] else "bin")
        python.mkdir(parents=True)
        (python / ("python" + self.module["EXE"])).touch()
        with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0)) as run, \
                redirect_stdout(io.StringIO()):
            self.assertTrue(self.install())
        args = run.call_args_list[0].args[0]
        declared = [s.strip() for s in self.spec.read_text(encoding="utf-8-sig").splitlines()
                    if s.strip() and not s.lstrip().startswith("#")]
        self.assertEqual(args, [str(python / ("python" + self.module["EXE"])),
                                "-m", "pip", "install", "--upgrade", "pip", *declared])

    def test_only_validated_text_reaches_child(self):
        self.spec.write_text("wafw00f==2.4.1", encoding="utf-8")

        def simulate(command, **kwargs):
            if "venv" in command:
                folder = self.root / "venv" / ("Scripts" if self.module["IS_WIN"] else "bin")
                folder.mkdir(parents=True)
                (folder / ("python" + self.module["EXE"])).touch()
                self.spec.write_text("PRIVATE_SENTINEL", encoding="utf-8")
                return subprocess.CompletedProcess(command, 0)
            return subprocess.CompletedProcess(command, 1)

        with patch("subprocess.run", side_effect=simulate) as run, redirect_stdout(io.StringIO()):
            self.assertFalse(self.install())
        self.assertEqual(run.call_args.args[0][-1], "wafw00f==2.4.1")

    def test_conflicts_block_child_processes(self):
        for content in ("", "wafw00f>=2.4.0\nwafw00f==1.0.0", "wafw00f>=2.4.0\n-r other.txt",
                        "# comment\fwafw00f==1.0.0\nwafw00f>=2.4.0",
                        "wafw00f @ PRIVATE_SENTINEL"):
            with self.subTest(case=len(content)):
                self.spec.write_text(content, encoding="utf-8")
                with patch("subprocess.run") as run, redirect_stdout(io.StringIO()) as log:
                    self.assertFalse(self.install())
                run.assert_not_called()
                self.assertNotIn("PRIVATE_SENTINEL", log.getvalue())

    def test_documented_binary_owners(self):
        document = (SOURCE.parent / "docs" / "DEPENDENCIES.md").read_text(encoding="utf-8")
        for name in self.module["PD_TOOLS"]:
            self.assertIn("github.com/projectdiscovery/" + name + ")", document)


class ProvenanceTests(OfflineCase):
    def setUp(self):
        super().setUp()
        self.record = dict(schema=1, package="python", version="3.14.0", source="system",
                           platform="linux-amd64", verification="unverified")
        self.dest = Path("inventory.json")

    def test_known_unknown_and_verified(self):
        from easm.provenance import save_success

        for record in (self.record, dict(self.record, version=None),
                       dict(self.record, verification="sha256", digest="a" * 64)):
            save_success(self.dest, record, succeeded=True)
            self.assertEqual(json.loads(self.dest.read_text(encoding="utf-8")), record)

    def test_invalid_and_failed_updates_preserve_bytes(self):
        from easm.provenance import save_success

        self.dest.write_bytes(b"previous")
        save_success(self.dest, self.record, succeeded=False)
        self.assertEqual(self.dest.read_bytes(), b"previous")
        for changes in (dict(schema=True), dict(schema=2), dict(username="PRIVATE_SENTINEL"),
                        dict(source="/tmp/local"), dict(platform="user@machine"),
                        dict(package="someone"), dict(version="unknown"), dict(verification="sha256"),
                        dict(digest="a" * 64), dict(verification="sha256", digest="bad")):
            with self.subTest(fields=list(changes)), self.assertRaises(ValueError):
                save_success(self.dest, dict(self.record, **changes), succeeded=True)
            self.assertEqual(self.dest.read_bytes(), b"previous")

    def test_success_never_unlinks_replaced_name(self):
        from easm.provenance import save_success

        with patch.object(Path, "unlink", side_effect=PermissionError) as unlink:
            save_success(self.dest, self.record, succeeded=True)
            unlink.assert_not_called()
        self.assertEqual(json.loads(self.dest.read_text(encoding="utf-8")), self.record)

    def test_replace_failure_removes_temporary_file(self):
        from easm.provenance import save_success

        self.dest.write_bytes(b"previous")
        with patch("os.replace", side_effect=PermissionError), self.assertRaises(PermissionError):
            save_success(self.dest, self.record, succeeded=True)
        self.assertEqual(self.dest.read_bytes(), b"previous")
        self.assertEqual(list(self.root.glob("inventory.json*")), [self.root / self.dest])
