# Local branch coverage

Windows CPython 3.14.6, 2027-01-01. Run `python -I -B tests/branch_check.py`
from the checkout root. The initial baseline is **540 of 1192 outcomes
(45.30%)**. This is bytecode branch coverage, not line coverage.

The denominator counts both destinations from each co_branches entry
across the application modules, run.py and install.py including nested
functions. The numerator counts distinct destinations observed via
sys.monitoring inside the temporary source copies. Tests, dependencies,
generated artifacts and the measurement code are outside the denominator.
Only the Windows CPython 3.14 job enforces this baseline because bytecode
and platform paths vary. Review interpreter changes before comparing runs.

| Area | Hit / possible |
|---|---:|
| results | 175 / 236 |
| installer | 78 / 118 |
| aggregate | 63 / 120 |
| config | 60 / 70 |
| report | 48 / 148 |
| batch | 37 / 54 |
| provenance | 32 / 42 |
| CLI | 29 / 38 |
| engine | 14 / 114 |
| tools | 4 / 60 |
| estimate, hostscan, portscan, waf and both launchers | 0 / 192 |

The suite deliberately avoids live operations. Gaps remain in the
launchers, platform-specific error paths and external I/O. Prioritize
synthetic fixtures and redaction failures when increasing coverage.

Named regression controls include test_fatal_error, test_mixed_batch,
test_empty_list, test_nested_duplicate_identifies_parent_without_names,
test_untrusted_errors_are_not_logged, test_locked_destination,
test_invalid_schema_preserves_good_rows and test_reject_unreviewed_files.
A ratio below BASELINE fails the check. Any reduction requires an explicit
decision in CODE_REVIEW_LOG.md, a justification, an updated table and an
independent review of the baseline change.
