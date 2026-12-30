"""Offline report contract. Only confirmed success permits an empty count."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

SOURCES = ("dns", "httpx", "tlsx", "cdncheck", "naabu", "nuclei", "subdomains")


@dataclass
class Result:
    rows: list
    status: str
    issues: list

    @property
    def count(self):
        return len(self.rows) if self.rows or self.status == "empty" else ""


def valid_record(row, source):
    if not isinstance(row, dict) or not row:
        return False
    arrays = {"httpx": ("a", "tech"), "dns": ("a", "aaaa", "cname", "ns"),
              "tlsx": ("subject_an",)}
    for key in arrays.get(source, ()):
        values = row.get(key)
        if values is not None and (not isinstance(values, list)
                                   or not all(isinstance(v, str) for v in values)):
            return False
    for key in ("url", "input", "title", "webserver", "cdn_name", "location") if source == "httpx" else ():
        if row.get(key) is not None and not isinstance(row[key], str):
            return False
    if source == "nuclei":
        info = row.get("info", {})
        if not isinstance(info, dict) or not isinstance(info.get("severity", ""), str):
            return False
        identity = (row.get("template-id", ""), info.get("name", ""))
        if not all(isinstance(field, str) for field in identity):
            return False
        if not any(field.strip() for field in identity):
            return False
        if not all(isinstance(row.get(key, ""), str) for key in ("matched-at", "host")):
            return False
    if source == "naabu":
        port = row.get("port")
        if type(port) not in (int, str) or not str(port).isascii() or not str(port).isdigit():
            return False
    return True


def read_result(directory, source):
    if not directory or not Path(directory).is_dir():
        return Result([], "failed", [(0, "missing_directory")])
    root = Path(directory)
    path = root / (source + (".txt" if source == "subdomains" else ".jsonl"))
    rows, issues = [], []
    try:
        marker = (root / (source + "_status.txt")).read_text(encoding="utf-8-sig").strip()
    except FileNotFoundError:
        marker = ""
    except (OSError, UnicodeError):
        marker = "ERROR"
    try:
        with path.open("rb") as stream:
            for number, raw in enumerate(stream, 1):
                try:
                    line = raw.decode("utf-8-sig").strip()
                    if not line:
                        continue
                    if source == "subdomains":
                        rows.append(line)
                        continue
                    row = json.loads(line)
                    # Escaped lone surrogates cannot be written to UTF-8 reports.
                    json.dumps(row, ensure_ascii=False, allow_nan=False).encode("utf-8")
                    if valid_record(row, source):
                        rows.append(row)
                    else:
                        issues.append((number, "invalid_record"))
                except (ValueError, RecursionError):
                    issues.append((number, "invalid_data"))
    except FileNotFoundError:
        if not marker and not (root / (source + "_run.log")).exists():
            return Result([], "skipped", [(0, "missing_file")])
        issues.append((0, "missing_file"))
    except OSError:
        issues.append((0, "read_error"))

    if marker.startswith("TRUNCATED"):
        status = "timed_out"
    elif marker.startswith("ERROR"):
        status = "failed"
    elif issues or marker != "OK":
        status = "partial" if rows else "failed"
    else:
        status = "complete" if rows else "empty"
    return Result(rows, status, issues)


def read_results(directory):
    return {source: read_result(directory, source) for source in SOURCES}


def diagnostics(results):
    return ", ".join(f"{source}={result.status}" for source, result in results.items()
                     if result.status in ("partial", "failed", "timed_out"))
