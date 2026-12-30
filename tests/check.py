"""Offline CI entry point. Keep tracebacks and fixture contents out of CI logs."""
import io
import sys
import tabnanny
import tokenize
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parent


def lint():
    sources = [ROOT / "install.py", ROOT / "run.py"]
    for directory in (ROOT / "easm", TESTS):
        sources.extend(sorted(directory.glob("*.py")))
    for source in sources:
        try:
            with tokenize.open(source) as stream:
                text = stream.read()
            compile(text, source.name, "exec")
            tabnanny.process_tokens(tokenize.generate_tokens(io.StringIO(text).readline))
        except (SyntaxError, tokenize.TokenError, tabnanny.NannyNag, UnicodeError):
            print("Syntax or indentation error in", source.relative_to(ROOT))
            return False
        except OSError:
            print("Cannot read", source.relative_to(ROOT))
            return False
    print("Syntax and indentation passed for", len(sources), "files")
    return True


def run():
    if not lint():
        return 1
    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        suite = unittest.defaultTestLoader.discover(str(TESTS))
        result = unittest.TextTestRunner(stream=io.StringIO()).run(suite)
    print("Tests:", result.testsRun, "Failures:", len(result.failures), "Errors:", len(result.errors))
    for case, _ in result.failures + result.errors:
        print("Failed:", case.id().split(" ", 1)[0])
    return 0 if result.testsRun and result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(run())
