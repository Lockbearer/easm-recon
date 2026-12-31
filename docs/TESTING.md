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

For a clean test environment use CPython 3.14 with its standard library.
Create a disposable environment outside the checkout with
`python -m venv --without-pip <temporary-directory>` and run the commands
above using its interpreter. No development packages or network are needed.
Include requirements.txt, config.example.json and docs/DEPENDENCIES.md when copying test inputs.
The runtime declaration permits one minimum or exact three-part version.
The offline suite rejects conflicting declarations without printing them.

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

## Configuration contract

Defaults load first. Project config.json and then user ~/.easm/config.json
replace individual tool lists and whole same-named profiles. The selected
profile replaces the default list for each tool it defines. Explicit CLI
arguments are appended last. Profiles and lists are not concatenated
across files. Settings are read once at import in each process.

Both files are optional UTF-8 JSON objects. A string _comment is allowed.
Each flags entry maps a built-in tool name to a list of strings. Each
profiles entry maps a printable, nonblank name to another tool map.
Repeated JSON fields, unsupported keys, invalid types and unreadable files
prevent either layer from being applied. The CLI returns 2 before dispatch.
Help and version remain available. Error locations use the file role and
one-based positions to avoid echoing private keys and values. Validation
covers structure only. The suite uses the tracked example and temporary
synthetic inputs exclusively.

## Exit status and compatibility

See the [status table](../README.md#compatibility-and-process-status).
Missing DNS or HTTP records without a result file, any failed, partial or
timed-out JSONL/subdomain result, and missing requested optional results
mark a report incomplete. Text-only port data is checked for file presence
only. This is report integrity, not a guarantee of underlying execution.
A dry run validates the presence of at least one usable list entry. It
does not produce a report. A batch with no usable report returns 1.
Usable reports must be readable, nonblank UTF-8. An all-partial batch
with usable reports returns 3.

## Packaging and platforms

The version source is easm/__init__.py. The build backend reads its
__version__ attribute. The package excludes workflow files, tests, the
installer, local configuration, external programs and working data.
Only build in an isolated staging directory. The project metadata targets
Python 3.8 and newer. Wheel validation uses Python 3.14 with pip and
setuptools 80.9.0 prepared separately. Run python -I -B tests/check_dist.py
for a temporary offline build, archive inspection and version check.
The helper copies only reviewed inputs, rejects unexpected members,
compares source and license bytes, then checks the installed version.
The source launchers remain unchanged. A wheel check does not establish
full installed runtime compatibility.

All test cases use temporary roots containing spaces and Turkish letters.
[Run 53054306607](https://github.com/Lockbearer/easm-recon/actions/runs/53054306607)
passed 66 tests on each of six combinations of CPython 3.8 and 3.14 with
Windows Server 2022, Ubuntu 22.04 and macOS 15 (Intel). All three 3.14 jobs
also verified the wheel contents and installed version against source.
See [branch coverage](COVERAGE.md) for a separate local check.
