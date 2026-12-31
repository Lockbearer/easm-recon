#!/usr/bin/env python3
"""Cross-platform installer for easm-recon.

Downloads the ProjectDiscovery tools (right binary for your OS/arch) from their
official GitHub releases, verifies SHA-256, and drops them in ./bin. Creates an
isolated venv and installs wafw00f into it.

  python install.py            # core tool set
  python install.py --templates  # also download nuclei templates

nmap is NOT installed automatically (platform package managers differ):
  Windows:  winget install Insecure.Nmap
  Debian/Ubuntu: sudo apt install nmap
  macOS:    brew install nmap
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import platform
import re
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
import zlib

ROOT = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(ROOT, "bin")
PD_TOOLS = ["httpx", "dnsx", "subfinder", "naabu", "cdncheck", "tlsx", "nuclei"]

IS_WIN = os.name == "nt"
EXE = ".exe" if IS_WIN else ""


def platform_tag():
    m = platform.machine().lower()
    arch = "arm64" if m in ("arm64", "aarch64") else "amd64"
    sysname = platform.system().lower()
    if sysname == "windows":
        return f"windows_{arch}"
    if sysname == "darwin":
        return f"macOS_{arch}"
    return f"linux_{arch}"


def _get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "easm-recon-installer"})
    return urllib.request.urlopen(req, timeout=60, context=ssl.create_default_context())


def _download(url, dest):
    with _get(url) as r, open(dest, "wb") as fh:
        shutil.copyfileobj(r, fh)


class ValidationError(ValueError):
    """Only fixed, local messages safe to display to the user."""


def _expected_digest(manifest, filename):
    matches = []
    for line in manifest.splitlines():
        fields = line.split(maxsplit=1)
        if len(fields) == 2 and fields[1] in (filename, "*" + filename):
            matches.append(fields[0])
    if len(matches) != 1 or not re.fullmatch(r"[0-9a-fA-F]{64}", matches[0]):
        raise ValidationError("missing, ambiguous or invalid SHA256 entry")
    return matches[0].lower()


def _verify_archive(path, expected):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    if digest.hexdigest() != expected:
        raise ValidationError("SHA256 mismatch")


def _stage_payload(path, name, staged):
    with zipfile.ZipFile(path) as archive:
        candidates = [item for item in archive.infolist()
                      if not item.is_dir() and item.filename.split("/")[-1] in (name, name + ".exe")]
        if len(candidates) != 1:
            raise ValidationError("missing or ambiguous archive payload")
        item = candidates[0]
        kind = stat.S_IFMT(item.external_attr >> 16)
        if not item.file_size or kind not in (0, stat.S_IFREG):
            raise ValidationError("invalid archive payload")
        with archive.open(item) as src, open(staged, "xb") as dst:
            shutil.copyfileobj(src, dst)
    if not IS_WIN:
        os.chmod(staged, os.stat(staged).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def install_pd_tool(name, tag):
    print(f"\n=== {name} ===")
    try:
        with _get(f"https://api.github.com/repos/projectdiscovery/{name}/releases/latest") as response:
            assets = json.load(response)["assets"]
        archives = [a for a in assets if a["name"].endswith(f"{tag}.zip")]
        manifests = [a for a in assets if a["name"].endswith("checksums.txt")]
        if len(archives) != 1 or len(manifests) != 1:
            raise ValidationError("missing or ambiguous release files")
        asset = archives[0]
        with _get(manifests[0]["browser_download_url"]) as response:
            expected = _expected_digest(response.read().decode("utf-8-sig"), asset["name"])

        # Fixed staging names keep remote filenames out of filesystem paths.
        with tempfile.TemporaryDirectory(dir=BIN) as work:
            path = os.path.join(work, "archive.zip")
            staged = os.path.join(work, "payload")
            _download(asset["browser_download_url"], path)
            _verify_archive(path, expected)
            print("  SHA256 verified")
            _stage_payload(path, name, staged)
            os.remove(path)
            os.replace(staged, os.path.join(BIN, name + EXE))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError, zipfile.BadZipFile,
            EOFError, http.client.HTTPException, zlib.error) as exc:
        reason = str(exc) if type(exc) is ValidationError else type(exc).__name__
        print(f"  {name} failed: {reason}")
        return False
    print(f"  installed -> bin/{name}{EXE}")
    return True


def _run_step(label, command, **kwargs):
    try:
        code = subprocess.run(command, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                              **kwargs).returncode
    except OSError as exc:
        print(f"  {label} failed: {type(exc).__name__}")
        return False
    if code:
        print(f"  {label} failed: exit {code}")
        return False
    return True


def install_wafw00f():
    print("\n### wafw00f (isolated venv)")
    spec = os.path.join(ROOT, "requirements.txt")
    try:
        with open(spec, encoding="utf-8-sig") as stream:
            entries = [line.strip() for line in stream.read().splitlines()
                       if line.strip() and not line.lstrip().startswith("#")]
    except (OSError, UnicodeError):
        print("  requirements.txt failed: unreadable")
        return False
    # This environment has one reviewed direct dependency. Reject pip options,
    # additional sources and duplicate declarations before running children.
    if len(entries) != 1 or not re.fullmatch(r"wafw00f(?:>=|==)[0-9]+(?:\.[0-9]+){2}", entries[0]):
        print("  requirements.txt failed: expected one wafw00f minimum or exact version")
        return False
    env = os.environ.copy()
    for var in ("PYTHONHOME", "PYTHONPATH"):
        env.pop(var, None)
    env["PYTHONNOUSERSITE"] = "1"
    venv = os.path.join(ROOT, "venv")
    vpy = os.path.join(venv, "Scripts" if IS_WIN else "bin", "python" + EXE)
    if not os.path.isfile(vpy):
        print("  creating venv...")
        if not _run_step("venv", [sys.executable, "-m", "venv", venv], env=env):
            return False
    if not os.path.isfile(vpy):
        print("  venv failed: missing interpreter")
        return False
    # Pass exactly the declaration we validated, even if the file later changes.
    if not _run_step("pip", [vpy, "-m", "pip", "install", "--upgrade", "pip", entries[0]], env=env):
        return False
    if not _run_step("import", [vpy, "-c", "import wafw00f"], env=env):
        return False
    try:
        with open(os.path.join(BIN, "python-path.txt"), "w", encoding="utf-8") as f:
            f.write(vpy)
    except OSError as exc:
        print(f"  interpreter record failed: {type(exc).__name__}")
        return False
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--templates", action="store_true", help="download nuclei templates")
    args = ap.parse_args()

    os.makedirs(BIN, exist_ok=True)
    tag = platform_tag()
    print(f"platform: {tag}")
    results = {name: install_pd_tool(name, tag) for name in PD_TOOLS}
    results["wafw00f"] = install_wafw00f()
    results["templates"] = None

    if args.templates and results.get("nuclei"):
        nuc = os.path.join(BIN, "nuclei" + EXE)
        results["templates"] = _run_step("templates", [nuc, "-update-templates"])

    print("\n=== installation results ===")
    labels = {True: "success", False: "failed", None: "skipped"}
    for name, status in results.items():
        print(f"  {name}: {labels[status]}")
    if False in results.values():
        return 1
    print("\nUsage:  python -m easm <host | list.txt> [--full --ports --nuclei --subs]")
    print("Tip: add a shim (see README) so you can run `easm <host>` from anywhere.")
    print("nmap (optional): winget install Insecure.Nmap  |  apt install nmap  |  brew install nmap")
    return 0


if __name__ == "__main__":
    sys.exit(main())
