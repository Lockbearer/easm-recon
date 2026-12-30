# Offline checks

From the checkout root with Python 3.14, run the same check as CI.

```sh
python -I -B tests/check.py
```

For local diagnostics use the verbose runner. Keep tracebacks local.

```sh
python -I -B -m unittest discover -s tests -v
```

Both use the standard library. No installer, tool binaries or real data are
required. Installer tests load a temporary copy of install.py with fake
release responses, inert ZIP contents and mocked process results. No
installed tools or live release endpoints are used.
The CI runner checks syntax and indentation, rejects an empty
suite and prints counts and failed case IDs. It omits assertion details.

## Adding a case

Subclass OfflineCase and import application modules inside each test after
setup. The harness copies only top-level Python sources from easm into a
temporary project, redirects home and cwd, and guards socket, DNS and process
calls used by the project. An attempted call fails cleanup even when caught.
These Python mocks are not an OS sandbox. Never use live targets or run
external programs. Run cases serially because process state is temporarily
changed. Do not use repository-wide test discovery.

Snapshots under tests/snapshots are synthetic. The sample folder is relative
so no local paths are stored. Text comparison normalizes newlines and strips
an optional UTF-8 BOM from generated files. Review diffs manually before
accepting new expectations. Do not copy personal results into tests.

## Report compatibility

The shared JSONL and subdomain reader uses OK for confirmed process success.
COMPLETE in historical data lacked exit-code evidence. Unverified data with
records is partial. This includes built-in fallback data without a verified
exit status. Timed-out and failed steps keep readable records. No file
or execution evidence means skipped. Missing expected files are failed.
Only OK plus readable, fully parsed empty input yields empty and a zero count.
Absent counts are blank. Detail totals count exported rows only.
The summary CSV appends vuln_status, sub_status and diagnostics. CSV exports
prefix a single quote to text beginning with =, +, - or @ after leading
whitespace, control characters or BOM. This changes the exported value.
Markdown tables escape pipes and backslashes and flatten line breaks.
The contract applies to JSONL and subdomain data, not other text formats.
