"""Measure application bytecode branch outcomes on CPython 3.14."""
import sys
from collections import defaultdict
from pathlib import Path
from types import CodeType

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check
from offline import CASE_PREFIX

# Exact ratio. Lower only with explicit, documented review.
BASELINE = (540, 1192)


def branches(code, name):
    for offset, left, right in code.co_branches():
        for edge in (left, right):
            yield (name, code.co_qualname, code.co_firstlineno, offset, edge)
    for item in code.co_consts:
        if isinstance(item, CodeType):
            yield from branches(item, name)


def measure():
    sources = [check.ROOT / "install.py", check.ROOT / "run.py"]
    sources.extend(sorted((check.ROOT / "easm").glob("*.py")))
    possible = set()
    for path in sources:
        code = compile(path.read_bytes(), path.name, "exec", dont_inherit=True)
        possible.update(branches(code, path.relative_to(check.ROOT).as_posix()))
    seen = set()
    monitor = sys.monitoring
    tool = monitor.COVERAGE_ID
    events = monitor.events
    mask = events.BRANCH_LEFT | events.BRANCH_RIGHT

    def observe(code, offset, dest):
        path = code.co_filename.replace("\\", "/")
        if "/" + CASE_PREFIX not in path:
            return monitor.DISABLE
        name = "/".join(path.split("/")[-2:]) if "/easm/" in path else path.split("/")[-1]
        edge = (name, code.co_qualname, code.co_firstlineno, offset, dest)
        if edge in possible:
            seen.add(edge)
        return monitor.DISABLE

    monitor.use_tool_id(tool, "offline-branch-check")
    try:
        monitor.register_callback(tool, events.BRANCH_LEFT, observe)
        monitor.register_callback(tool, events.BRANCH_RIGHT, observe)
        monitor.set_events(tool, mask)
        status = check.run()
    finally:
        monitor.set_events(tool, 0)
        monitor.free_tool_id(tool)
    if status:
        return 1

    totals = defaultdict(lambda: [0, 0])
    for edge in possible:
        counts = totals[edge[0]]
        counts[0] += int(edge in seen)
        counts[1] += 1
    for name, (hit, total) in sorted(totals.items()):
        print(f"{name} {hit}/{total}")
    print(f"Branch outcomes {len(seen)}/{len(possible)}")
    if not possible or not seen:
        return 1
    hit, total = BASELINE
    if len(seen) * total < len(possible) * hit:
        print("Branch coverage decreased. Review the baseline before changing it.")
        return 1
    return 0


if __name__ == "__main__":
    if sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 14):
        sys.exit("Branch baseline requires CPython 3.14")
    sys.exit(measure())
