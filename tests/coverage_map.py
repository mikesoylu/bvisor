"""Check or refresh the source positions compiled into runb symbolize."""
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
KERNEL = ROOT / "src/kernel.blood"
SITES = ROOT / "src/coverage_sites.blood"


def source_map():
    source = KERNEL.read_text()
    path = KERNEL.relative_to(ROOT).as_posix()
    # Include the source revision in the IDs to reject mismatched traces.
    revision = 2166136261
    for byte in source.encode():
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
    result = [
        "namespace bvisor", "",
        f"// Generated from the service_call dispatch in {path}.",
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
