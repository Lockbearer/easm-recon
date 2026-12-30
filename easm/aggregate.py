"""Combine per-host scan outputs into batch-level CSVs + a merged report.

`host_dirs` maps each host to the EXACT output directory produced by this batch
run, so aggregation is deterministic — it never guesses a "latest" directory.
"""
from __future__ import annotations

import csv
import glob
import json
import os
import re

from .results import diagnostics, read_results


def _read(path):
    if not os.path.isfile(path):
        return ""
    with open(path, encoding="utf-8-sig", errors="replace") as stream:
        return stream.read()


def aggregate(hosts, host_dirs, batch_dir):
    summary, nuclei_rows, sub_rows, port_rows = [], [], [], []

    for h in hosts:
        s = {"host": h, "ip": "", "status": "", "server": "", "cdn_waf": "", "waf": "",
             "tls": "", "ports": "", "vuln_sev": "", "title": ""}
        nd = host_dirs.get(h)
        results = read_results(nd)
        s.update(vuln_status=results["nuclei"].status, sub_status=results["subdomains"].status,
                 diagnostics=diagnostics(results))
        _fill_nuclei(s, h, results["nuclei"], nuclei_rows)
        _fill_subs(s, h, results["subdomains"], sub_rows)
        if nd and os.path.isdir(nd):
            _fill_http(s, h, results["httpx"].rows)
            _fill_waf(s, nd)
            _fill_tls(s, results["tlsx"].rows)
            _fill_ports(s, h, nd, port_rows, results["naabu"].rows)
        summary.append(s)

    _write_csv(os.path.join(batch_dir, "summary.csv"),
               ["host", "ip", "status", "server", "cdn_waf", "waf", "tls", "ports",
                "vuln_count", "vuln_sev", "sub_count", "title", "vuln_status", "sub_status", "diagnostics"], summary)
    _write_csv(os.path.join(batch_dir, "nuclei.csv"),
               ["host", "severity", "name", "template", "matched_at"], nuclei_rows)
    _write_csv(os.path.join(batch_dir, "subdomains.csv"), ["host", "subdomain"], sub_rows)
    _write_csv(os.path.join(batch_dir, "ports.csv"), ["host", "port", "service", "version"], port_rows)

    _write_md(batch_dir, summary, host_dirs, hosts)
    return {"nuclei": len(nuclei_rows), "subdomains": len(sub_rows), "ports": len(port_rows)}


def _fill_http(s, h, rows):
    for j in rows:
        inp = (j.get("input", "") or "").lstrip("\ufeff")
        match = inp == h or j.get("host", "") == h or ("//" + h) in (j.get("url", "") or "")
        if match or not s["status"]:
            s["status"] = j.get("status_code", "")
            s["server"] = j.get("webserver", "")
            s["title"] = (j.get("title", "") or "")[:50]
            s["cdn_waf"] = j.get("cdn_name", "")
            s["ip"] = ",".join((j.get("a") or [])[:3])
            if match:
                break


def _fill_waf(s, nd):
    for wf in sorted(glob.glob(os.path.join(nd, "wafw00f_*.json"))):
        try:
            with open(wf, encoding="utf-8-sig", errors="replace") as stream:
                data = json.load(stream)
        except ValueError:
            continue
        det = [d for d in data if d.get("detected")]
        if det:
            s["waf"] = det[0].get("firewall", "")
            return
        if data and not s["waf"]:
            s["waf"] = "none"


def _fill_tls(s, rows):
    for j in rows:
        if j.get("tls_version"):
            s["tls"] = j["tls_version"]
            return


def _fill_ports(s, h, nd, port_rows, rows):
    plist = []
    nm = _read(os.path.join(nd, "nmap.txt"))
    if nm:
        for m in re.finditer(r"^(\d+)/tcp[ \t]+open[ \t]+(\S+)[ \t]*(.*)$", nm, re.M):
            port, svc, ver = m.group(1), m.group(2), m.group(3).strip()
            if "unrecognized despite" in ver or ver.startswith("SF:"):
                ver = ""
            plist.append(port)
            port_rows.append({"host": h, "port": port, "service": svc, "version": ver[:60]})
    if not plist:
        m = re.search(r"OPEN PORTS:\s*(.*)", _read(os.path.join(nd, "portscan.txt")))
        if m and m.group(1).strip() and "none" not in m.group(1).lower():
            for port in [p.strip() for p in m.group(1).split(",") if p.strip()]:
                plist.append(port)
                port_rows.append({"host": h, "port": port, "service": "", "version": ""})
    if not plist:
        for j in rows:
            if j.get("port"):
                port = str(j["port"])
                plist.append(port)
                port_rows.append({"host": h, "port": port, "service": "", "version": ""})
    s["ports"] = ",".join(plist)


def _fill_nuclei(s, h, result, nuclei_rows):
    nu = result.rows
    sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for r in nu:
        info = r.get("info", {}) or {}
        se = info.get("severity") or "unknown"
        sev[se] = sev.get(se, 0) + 1
        nuclei_rows.append({"host": h, "severity": se,
                            "name": info.get("name", r.get("template-id", "")),
                            "template": r.get("template-id", ""),
                            "matched_at": r.get("matched-at", r.get("host", ""))})
    s["vuln_count"] = result.count
    s["vuln_sev"] = ",".join(f"{n}{k[0].upper()}" for k, n in
                             (("critical", sev["critical"]), ("high", sev["high"]),
                              ("medium", sev["medium"]), ("low", sev["low"])) if n)


def _fill_subs(s, h, result, sub_rows):
    s["sub_count"] = result.count
    for sd in result.rows:
        sub_rows.append({"host": h, "subdomain": sd})


def _csv_cell(value):
    if isinstance(value, str) and re.sub(r"^[\s\x00-\x1f\ufeff]+", "", value).startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def _md_cell(value):
    return " ".join(str(value).splitlines()).replace("\\", "\\\\").replace("|", "\\|")


def _write_csv(path, cols, data):
    with open(path, "w", encoding="utf-8-sig", newline="") as f:
        wr = csv.DictWriter(f, fieldnames=cols)
        wr.writeheader()
        for r in data:
            wr.writerow({key: _csv_cell(value) for key, value in r.items()})


def _count_cell(count, status, severity=""):
    if count == "":
        return status
    return f"{count} ({status}{', ' + severity if severity else ''})"


def _write_md(batch_dir, summary, host_dirs, hosts):
    header = ["| Host | IP | HTTP | Server | CDN/WAF | wafw00f | TLS | Ports | Vuln | Subs | Diagnostics |",
              "|---" * 11 + "|"]
    rows = []
    for record in summary:
        cells = [record[k] for k in ("host", "ip", "status", "server", "cdn_waf", "waf", "tls", "ports")]
        cells.extend([_count_cell(record["vuln_count"], record["vuln_status"], record["vuln_sev"]),
                      _count_cell(record["sub_count"], record["sub_status"]), record["diagnostics"]])
        rows.append("| " + " | ".join(map(_md_cell, cells)) + " |")
    md = [f"# Batch scan summary ({len(summary)} hosts)", ""] + header + rows + [""]
    md.append("_Detail files: nuclei.csv, subdomains.csv, ports.csv and report.md_")
    with open(os.path.join(batch_dir, "summary.md"), "w", encoding="utf-8") as stream:
        stream.write("\n".join(md))

    rep = [f"# Batch scan report ({len(summary)} hosts)", "", "## Summary"] + header + rows
    rep += ["", "## Per-host detail", ""]
    for h in hosts:
        nd = host_dirs.get(h)
        rep.append("<hr>")
        rep.append("")
        rp = os.path.join(nd, "report.md") if nd else None
        rep.append(_read(rp).rstrip() if (rp and os.path.isfile(rp)) else f"# {h}\n- (report not found)")
        rep.append("")
    with open(os.path.join(batch_dir, "report.md"), "w", encoding="utf-8") as stream:
        stream.write("\n".join(rep))
