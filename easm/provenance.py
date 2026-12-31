"""Offline record format v1. Callers supply evidence, never local identifiers."""
import json
import os
from pathlib import Path
import re
import tempfile

PACKAGES = frozenset("python pip wafw00f nmap httpx dnsx subfinder naabu cdncheck tlsx nuclei nuclei-templates".split())
FIELDS = {"schema", "package", "version", "source", "platform", "verification"}


def validate(record):
    if not isinstance(record, dict) or type(record.get("schema")) is not int or record["schema"] != 1:
        raise ValueError("unsupported schema")
    verified = record.get("verification") == "sha256"
    if set(record) != (FIELDS | {"digest"} if verified else FIELDS):
        raise ValueError("unexpected or missing fields")
    if not isinstance(record["package"], str) or record["package"] not in PACKAGES:
        raise ValueError("invalid package")
    if record["source"] not in ("system", "python-index", "upstream-release", "unknown"):
        raise ValueError("invalid source")
    if not isinstance(record["platform"], str) or not re.fullmatch(
            r"(windows|linux|macos)-(amd64|arm64)|unknown", record["platform"]):
        raise ValueError("invalid platform")
    version = record["version"]
    if version is not None and (not isinstance(version, str)
                                or not re.fullmatch(r"[0-9]{1,8}(?:\.[0-9]{1,8}){1,3}", version)):
        raise ValueError("invalid version")
    if verified:
        if not isinstance(record["digest"], str) or not re.fullmatch("[0-9a-f]{64}", record["digest"]):
            raise ValueError("invalid SHA-256 digest")
    elif record["verification"] != "unverified":
        raise ValueError("invalid verification")


def save_success(destination, record, *, succeeded):
    """Replace one local record only after a successful operation and validation."""
    if succeeded is not True:
        return
    if isinstance(record, dict):
        record = dict(record)
    validate(record)
    path = Path(destination)
    payload = json.dumps(record, sort_keys=True, allow_nan=False) + "\n"
    stream = tempfile.NamedTemporaryFile(dir=path.parent, prefix=path.name + ".",
                                         delete=False, mode="w", encoding="utf-8")
    temporary = Path(stream.name)
    try:
        with stream:
            stream.write(payload)
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
