"""Review wheel contents before an isolated version check. No source discovery."""
import ast
import subprocess
import sys
import tempfile
from email.parser import BytesParser
from pathlib import Path
from zipfile import BadZipFile, ZipFile

ROOT = Path(__file__).resolve().parents[1]
MODULES = frozenset(("__init__ __main__ aggregate batch cli config engine estimate hostscan "
                     "portscan provenance report results tools waf").split())
SOURCES = {"easm/" + module + ".py" for module in MODULES}


def source_version():
    tree = ast.parse((ROOT / "easm/__init__.py").read_text(encoding="utf-8"))
    versions = [ast.literal_eval(node.value) for node in tree.body if isinstance(node, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id == "__version__" for t in node.targets)]
    if len(versions) != 1 or not isinstance(versions[0], str):
        raise ValueError("invalid source version")
    return versions[0]


def verify(wheel):
    version = source_version()
    prefix = f"easm_recon-{version}.dist-info/"
    allowed = SOURCES | {prefix + name for name in
                         ("METADATA", "WHEEL", "RECORD", "top_level.txt", "licenses/LICENSE")}
    with ZipFile(wheel) as archive:
        names = archive.namelist()
        if set(names) != allowed or len(names) != len(allowed):
            raise ValueError("unexpected, missing or duplicate wheel entries")
        for name in SOURCES | {"LICENSE"}:
            member = name if name != "LICENSE" else prefix + "licenses/LICENSE"
            if archive.read(member) != (ROOT / name).read_bytes():
                raise ValueError("wheel content differs from reviewed inputs")
        meta = BytesParser().parsebytes(archive.read(prefix + "METADATA"))
        if meta.get("Name") != "easm-recon" or meta.get("Version") != version:
            raise ValueError("distribution identity mismatch")
    return version


def installed_version(stage):
    expected = stage / "site" / "easm" / "__init__.py"
    if not expected.is_file():
        raise ValueError("missing staged package")
    probe = ("import sys, pathlib; sys.path.insert(0, 'site'); import easm; "
             "print(easm.__version__ if pathlib.Path(easm.__file__).resolve() == "
             "pathlib.Path('site/easm/__init__.py').resolve() else '')")
    return subprocess.check_output([sys.executable, "-I", "-S", "-B", "-c", probe],
                                   cwd=stage, text=True, stderr=subprocess.DEVNULL).strip()


def main():
    with tempfile.TemporaryDirectory() as temp:
        stage = Path(temp)
        (stage / "easm").mkdir()
        for name in SOURCES | {"pyproject.toml", "LICENSE"}:
            source = ROOT / name
            if source.is_symlink() or source.parent.is_symlink():
                raise ValueError("unexpected source link")
            (stage / name).write_bytes(source.read_bytes())
        pip = [sys.executable, "-I", "-m", "pip", "--isolated", "--disable-pip-version-check"]
        subprocess.run(pip + ["wheel", "--no-index", "--no-deps", "--no-build-isolation", "."],
                       cwd=stage, check=True, capture_output=True)
        wheel, = stage.glob("*.whl")
        version = verify(wheel)
        subprocess.run(pip + ["install", "--no-index", "--no-deps", "--target", "site", wheel.name],
                       cwd=stage, check=True, capture_output=True)
        if installed_version(stage) != version:
            raise ValueError("installed version mismatch")
        print("Wheel allowlist and version passed", version)


def cli():
    try:
        main()
    except (OSError, ValueError, BadZipFile, subprocess.SubprocessError):
        sys.exit("Wheel validation failed. Check build dependencies and reviewed inputs.")


if __name__ == "__main__":
    cli()
