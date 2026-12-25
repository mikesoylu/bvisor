"""Compare runsc's declared Linux/amd64 support with bvisor's base filter.

A permitted syscall can still fail or expose different semantics in the guest.
This inventory is separate from the black-box observations in compare.py.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import subprocess


ACTIONS = ("Linux", "conditional", "supervisor", "ptrace", "systrap", "EPERM", "ENOSYS", "unnamed")
DENIED = ("EPERM", "ENOSYS", "unnamed")


def inventory(runtime, reference, optional=False, ptrace=False, systrap=False, mlock=False):
    flags = ["--landlock=enabled", "--iouring"] if optional else []
    if ptrace:
        flags.append("--platform=ptrace")
    if systrap:
        flags.append("--platform=systrap")
    if mlock:
        flags.append("--allow-mlock")
    rows = subprocess.check_output([runtime, *flags, "help", "syscalls"], text=True, timeout=10).splitlines()
    if rows[1].split() != ["NR", "NAME", "ACTION"]:
        raise ValueError("unexpected runtime syscall report")
    local = {}
    for line in rows[2:]:
        nr, name, action = line.split("\t")
        number = int(nr)
        if number in local or action not in ACTIONS[:-1]:
            raise ValueError(line)
        local[number] = name, action
    output = subprocess.check_output([reference, "help", "syscalls", "--os=linux",
                                      "--arch=amd64", "--format=json"], timeout=10)
    other = {int(key): entry for key, entry in json.loads(output)["linux"]["amd64"]["syscalls"].items()}
    result = []
    for nr in sorted(local.keys() | other.keys()):
        entry = other.get(nr, {})
        name, action = local.get(nr, (entry.get("name"), "unnamed"))
        if nr in other and name != entry["name"]:
            raise ValueError(f"syscall {nr} is {name} here and {entry['name']} in the reference")
        result.append(dict(nr=nr, name=name, action=action, support=entry.get("support", "Unnamed")))
    return result


def gaps(data):
    # fsconfig distinguishes invalid descriptor slots in the supervisor,
    # but no mount contexts are available. Keep it in the gap list.
    return [r for r in data if (r["action"] in DENIED or r["name"] == "fsconfig")
            and r["support"] in ("Full Support", "Partial Support")]


def check_docs(runtime, reference):
    root = Path(__file__).resolve().parents[1]
    security = (root / "SECURITY.md").read_text()
    compat = (root / "COMPATIBILITY.md").read_text()
    architecture = (root / "ARCHITECTURE.md").read_text()
    base = inventory(runtime, reference)
    policy = Counter(r["action"] for r in base if r["action"] != "unnamed")
    for action, count in policy.items():
        if f"| {action} | {count} |" not in security:
            raise ValueError(f"SECURITY.md should report {count} for {action}")
    conditional = next(line for line in security.splitlines() if line.startswith("Conditional calls include "))
    for row in base:
        if row["action"] == "conditional" and not re.search(r"\b" + re.escape(row["name"]) + r"\b", conditional):
            raise ValueError(f"SECURITY.md is missing conditional syscall {row['name']}")
    for status in sorted({row["support"] for row in base}):
        counts = Counter(r["action"] for r in base if r["support"] == status)
        numbers = [counts[action] for action in ACTIONS if action != "systrap"]
        assert sum(numbers) == sum(counts.values())
        line = "| " + " | ".join([status.capitalize(), *map(str, numbers), str(sum(numbers))]) + " |"
        if line not in compat:
            raise ValueError(f"COMPATIBILITY.md expected row {line}")
    default = len(gaps(base))
    optional = len(gaps(inventory(runtime, reference, optional=True)))
    locked = len(gaps(inventory(runtime, reference, optional=True, mlock=True)))
    for doc, claims in (
        (architecture, (f"{default} syscalls blocked by default", f"lists {optional}.", f"leaves {locked}.")),
        (compat, (f"{default} calls with full or partial reference support", f"leaving {optional} denied calls",
                  f"has {locked} denied calls")),
    ):
        for claim in claims:
            if claim not in doc:
                raise ValueError(f"Missing or stale syscall count {claim!r}")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--runtime", default="./runb")
    p.add_argument("--runsc", default="runsc")
    p.add_argument("--optional", action="store_true", help="enable guest Landlock and io_uring in bvisor")
    platform = p.add_mutually_exclusive_group()
    platform.add_argument("--ptrace", action="store_true", help="select ptrace without inline ID handling")
    platform.add_argument("--systrap", action="store_true", help="select the default systrap platform explicitly")
    p.add_argument("--allow-mlock", action="store_true", help="show eligible guest memory locking rules")
    p.add_argument("--json", action="store_true", help="emit all rows as JSON")
    p.add_argument("--gaps", action="store_true", help="list denied calls with full or partial reference support")
    p.add_argument("--check-docs", action="store_true", help="verify published counts for all three profiles")
    args = p.parse_args()
    if args.check_docs:
        check_docs(args.runtime, args.runsc)
    data = inventory(args.runtime, args.runsc, args.optional, args.ptrace, args.systrap, args.allow_mlock)
    if args.json:
        print(json.dumps(data, indent=2))
        return
    print("Reference support | " + " | ".join(ACTIONS) + " | Total")
    for status in sorted({row["support"] for row in data}):
        counts = Counter(r["action"] for r in data if r["support"] == status)
        print(" | ".join([status, *(str(counts[a]) for a in ACTIONS), str(sum(counts.values()))]))
    missing = gaps(data)
    print(f"{len(missing)} denied or unnamed calls with full or partial reference support")
    if args.gaps:
        for r in missing:
            print(r["nr"], r["name"], r["action"], r["support"], sep="\t")


if __name__ == "__main__":
    main()
