"""Offline checks of the distribution review gate using in-memory fixtures."""
import io
import zipfile
from unittest.mock import patch

import check_dist
from offline import OfflineCase


class WheelPolicy(OfflineCase):
    def fixture(self, extra=None, version=None):
        data = io.BytesIO()
        current = check_dist.source_version()
        prefix = f"easm_recon-{current}.dist-info/"
        with zipfile.ZipFile(data, "w") as archive:
            for name in check_dist.SOURCES:
                archive.writestr(name, (check_dist.ROOT / name).read_bytes())
            archive.writestr(prefix + "licenses/LICENSE", (check_dist.ROOT / "LICENSE").read_bytes())
            archive.writestr(prefix + "METADATA", f"Name: easm-recon\nVersion: {version or current}\n")
            for name in ("WHEEL", "RECORD", "top_level.txt"):
                archive.writestr(prefix + name, "")
            if extra:
                archive.writestr(extra, "synthetic")
        return data

    def test_expected_wheel_layout(self):
        self.assertEqual(check_dist.verify(self.fixture()), check_dist.source_version())

    def test_corrupt_archive_exits_with_generic_message(self):
        with patch.object(check_dist, "main", lambda: check_dist.verify(io.BytesIO(b"broken"))):
            with self.assertRaises(SystemExit) as error:
                check_dist.cli()
        self.assertEqual(error.exception.code,
                         "Wheel validation failed. Check build dependencies and reviewed inputs.")

    def test_reject_unreviewed_files(self):
        for name in ("private.json", "easm/extra.py", "bin/dummy", "../outside"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                check_dist.verify(self.fixture(extra=name))

    def test_reject_mismatched_version(self):
        with self.assertRaises(ValueError):
            check_dist.verify(self.fixture(version="0.0.0"))

    def test_missing_install_never_uses_global_package(self):
        with self.assertRaises(ValueError):
            check_dist.installed_version(self.root)
