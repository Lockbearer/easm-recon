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


TEXT_FIELDS = {
    "httpx": ("url", "input", "host", "title", "webserver", "cdn_name", "location"),
    "dns": ("host",),
    "tlsx": ("host", "tls_version", "subject_cn"),
    "cdncheck": ("input", "cdn_name", "waf_name", "cloud_name"),
}
LIST_FIELDS = {"httpx": ("a", "tech"), "dns": ("a", "aaaa", "cname", "ns"),
               "tlsx": ("subject_an",)}
BOOL_FIELDS = {"tlsx": ("expired", "self_signed", "mismatched"),
               "cdncheck": ("cdn", "waf", "cloud")}


def _number(value, low, high):
    if type(value) is int:
        return low <= value <= high
    return (isinstance(value, str) and 0 < len(value) <= len(str(high))
            and value.isascii() and value.isdigit() and low <= int(value) <= high)


def _strings(value):
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


def valid_record(row, source):
    if not isinstance(row, dict) or not row:
        return False
    if source == "naabu":
        return _number(row.get("port"), 1, 65535)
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
        return True

    texts = TEXT_FIELDS[source]
    arrays = LIST_FIELDS.get(source, ())
    if any(row.get(k) is not None and not isinstance(row[k], str) for k in texts):
        return False
    if any(row.get(k) is not None and not _strings(row[k]) for k in arrays):
        return False
    if any(row.get(k) is not None and type(row[k]) is not bool for k in BOOL_FIELDS.get(source, ())):
        return False
    if source == "httpx" and row.get("status_code") is not None:
        return _number(row["status_code"], 100, 599)
    if source == "tlsx":
        issuer = row.get("issuer_org")
        if issuer is not None and not isinstance(issuer, str) and not _strings(issuer):
            return False
        if row.get("port") is not None and not _number(row["port"], 1, 65535):
            return False
    return (any((row.get(k) or "").strip() for k in texts)
            or any(v.strip() for k in arrays for v in row.get(k) or []))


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


def report_exit(directory, opts):
    """Classify the report, not the presence or absence of findings."""
    try:
        with (Path(directory) / "report.md").open(encoding="utf-8-sig") as stream:
            usable = False
            for chunk in iter(lambda: stream.read(65536), ""):
                if chunk.strip():
                    usable = True
    except (OSError, UnicodeError):
        return 1
    if not usable:
        return 1
    results = read_results(directory)
    if diagnostics(results):
        return 3
    required = ["dns", "httpx"]
    if opts.get("subs"):
        required.append("subdomains")
    if opts.get("nuclei"):
        required.append("nuclei")
    if opts.get("ports") and results["naabu"].status == "skipped":
        if not any((Path(directory) / file).is_file() for file in ("nmap.txt", "portscan.txt")):
            return 3
    return 3 if any(results[key].status == "skipped" for key in required) else 0
