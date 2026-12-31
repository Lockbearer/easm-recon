"""Run each case against a fresh source-only copy with no external I/O."""
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

CASE_PREFIX = "easm \u0130\u011f\u00fc "
SOURCE = Path(__file__).resolve().parents[1] / "easm"


def unload_package():
    for name in list(sys.modules):
        if name == "easm" or name.startswith("easm."):
            del sys.modules[name]


class OfflineCase(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix=CASE_PREFIX))).resolve()
        home = self.root / "test home"
        home.mkdir()
        package = self.root / "easm"
        package.mkdir()
        for source in SOURCE.glob("*.py"):
            shutil.copyfile(source, package / source.name)

        stack.callback(os.chdir, Path.cwd())
        os.chdir(self.root)
        stack.enter_context(patch.dict(os.environ, HOME=str(home), USERPROFILE=str(home)))
        stack.enter_context(patch.object(sys, "path", [str(self.root), *sys.path]))
        previous = {k: v for k, v in sys.modules.items()
                    if k == "easm" or k.startswith("easm.")}
        unload_package()
        stack.callback(sys.modules.update, previous)
        stack.callback(unload_package)

        self.attempts = []
        self.addCleanup(self.assertEqual, self.attempts, [])
        for name in ("socket.socket", "socket.create_connection", "socket.getaddrinfo",
                     "socket.gethostbyname", "socket.gethostbyname_ex", "socket.gethostbyaddr",
                     "socket.getnameinfo", "subprocess.Popen", "os.system"):
            stack.enter_context(patch(name, side_effect=self.block(name)))

    def block(self, name):
        def deny(*args, **kwargs):
            self.attempts.append(name)
            raise AssertionError("Blocked external call: " + name)
        return deny
