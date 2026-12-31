"""Configuration privacy and rejection behaviour with temporary files only."""
import io
import json
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

from offline import OfflineCase, SOURCE


class ConfigTests(OfflineCase):
    def test_optional_and_example(self):
        from easm import config

        self.assertIsNone(config.CONFIG_ERROR)
        template = (SOURCE.parent / "config.example.json").read_text(encoding="utf-8")
        config.validate(json.loads(template))

    def test_schema_errors(self):
        from easm import config

        for obj, location in [
            ([], "root"), ({"PRIVATE_SENTINEL": 0}, "root"),
            ({"flags": None}, "flags"), ({"flags": {"PRIVATE_SENTINEL": []}}, "flags"),
            ({"profiles": {"PRIVATE_SENTINEL": []}}, "profiles[1]"),
            ({"profiles": {" ": {}}}, "profiles[1]"),
            ({"flags": {"dnsx": [1]}}, "flags.dnsx"),
            ({"flags": {"dnsx": ["x\x00"]}}, "flags.dnsx"),
            ({"_comment": []}, "_comment"),
        ]:
            with self.subTest(location=location):
                with self.assertRaises(config.ConfigError) as caught:
                    config.validate(obj)
                self.assertIn(location, str(caught.exception))
                self.assertNotIn("PRIVATE_SENTINEL", str(caught.exception))

    def test_broken_user_file_rejects_both_layers(self):
        Path("config.json").write_text('{"flags":{"dnsx":["PRIVATE_SENTINEL"]}}')
        user = Path.home() / ".easm"
        user.mkdir()
        (user / "config.json").write_text('{\n"PRIVATE_SENTINEL": }')
        from easm import cli, config

        self.assertNotIn("PRIVATE_SENTINEL", config.DEFAULT_FLAGS["dnsx"])
        with redirect_stderr(io.StringIO()) as err, patch.object(cli.engine, "scan_host") as scan:
            self.assertEqual(cli.main(["fixture.invalid"]), 2)
            scan.assert_not_called()
        self.assertIn("user config.json", err.getvalue())
        self.assertIn("line 2", err.getvalue())
        self.assertNotIn("PRIVATE_SENTINEL", err.getvalue())
        self.assertNotIn(str(self.root), err.getvalue())
        with self.assertRaises(config.ConfigError):
            config.flags_for("dnsx")

    def test_duplicate_field(self):
        Path("config.json").write_text('{"flags":{"dnsx":[],"dnsx":[]}}')
        from easm import config

        self.assertIn("duplicate", config.CONFIG_ERROR)

    def test_nested_duplicate_identifies_parent_without_names(self):
        Path("config.json").write_text(
            '{"profiles":{"first":{},"PRIVATE_SENTINEL":{"dnsx":[],"dnsx":[]}}}')
        from easm import config

        self.assertIn("profiles[2]", config.CONFIG_ERROR)
        self.assertIn("duplicate", config.CONFIG_ERROR)
        self.assertIn("entry 2", config.CONFIG_ERROR)
        self.assertNotIn("PRIVATE_SENTINEL", config.CONFIG_ERROR)

    def test_invalid_bytes(self):
        Path("config.json").write_bytes(b"\xff")
        from easm import config

        self.assertIn("project config.json", config.CONFIG_ERROR)
        self.assertIn("UTF-8", config.CONFIG_ERROR)

    def test_malformed_cli_option_redacted(self):
        from easm import cli

        with redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.main(["fixture.invalid", "--dnsx-args='PRIVATE_SENTINEL"]), 2)
        self.assertNotIn("PRIVATE_SENTINEL", err.getvalue())

    def test_unknown_profile_hides_private_names(self):
        Path("config.json").write_text('{"profiles":{"PRIVATE_SENTINEL":{}}}')
        from easm import cli

        with redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.main(["fixture.invalid", "--profile", "BAD_SENTINEL"]), 2)
        self.assertIn("--profile", err.getvalue())
        self.assertNotIn("SENTINEL", err.getvalue())

    def test_unreadable_file(self):
        Path("config.json").mkdir()
        from easm import config

        self.assertEqual(config.CONFIG_ERROR, "project config.json: cannot read file")
