"""Check or refresh the source positions compiled into runb symbolize."""
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
KERNEL = ROOT / "src/kernel.blood"
TASKS = ROOT / "src/application_tasks.blood"
SOURCES = (KERNEL, TASKS)
SITES = ROOT / "src/coverage_sites.blood"


def source_map():
    source = KERNEL.read_text()
    path = KERNEL.relative_to(ROOT).as_posix()
    # Include the source revision in the IDs to reject mismatched traces.
    revision = 2166136261
    tasks = TASKS.read_text()
    for byte in (source + "\0" + tasks).encode():
        revision = (revision ^ byte) * 16777619 & 0xffffffff
    body = source.index("    match r.nr {", source.index("fn service_call("))
    end = source.index("\n    }\n}", body)
    sites = {}
    for case in re.finditer(r"^        (\d+(?: \|\s+\d+)*) =>", source[body:end], re.M):
        start = body + case.start(1)
        for label in re.finditer(r"\d+", case.group(1)):
            nr = int(label.group())
            assert nr not in sites and nr < 512
            position = start + label.start()
            line = source.count("\n", 0, position) + 1
            column = position - source.rfind("\n", 0, position)
            sites[nr] = f"{path}:{line}.{column},{line}.{column + len(label.group())}"
    # Some task syscalls reach a register stop or an early notification
    # before the general dispatch. Keep existing locations for shared arms.
    table = re.search(r"fn application_task_calls\(\) -> Vec<u32> \{\s*\[([\d,\s]+)\]", tasks)
    assert table, "expected the application task dispatch list"
    for label in re.finditer(r"\d+", table.group(1)):
        nr = int(label.group())
        assert nr < 512
        if nr in sites:
            continue
        position = table.start(1) + label.start()
        line = tasks.count("\n", 0, position) + 1
        column = position - tasks.rfind("\n", 0, position)
        location = TASKS.relative_to(ROOT).as_posix()
        sites[nr] = f"{location}:{line}.{column},{line}.{column + len(label.group())}"
    result = [
        "namespace bvisor", "",
        "// Generated from the syscall dispatcher and the application task table.",
        "// Refresh after edits with python3 tests/coverage_map.py --write.",
        f"const DISPATCH_BASE: u64 = 0x{0xffffffffffffffff - (revision << 20):016x}", "",
        "fn dispatch_location(nr: u32) -> str {",
        "    match nr {",
    ]
    result.extend(f'        {nr} => "{where}",' for nr, where in sorted(sites.items()))
    result.extend(['        _ => "",', "    }", "}", ""])
    return "\n".join(result)


def verify():
    assert SITES.read_text() == source_map(), (
        "Refresh the dispatcher map with python3 tests/coverage_map.py --write")


if __name__ == "__main__":
    if sys.argv[1:] == ["--write"]:
        SITES.write_text(source_map())
    verify()
