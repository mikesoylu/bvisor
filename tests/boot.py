"""Compare supervisor startup phases using the common --boot-times-log format."""
import argparse
import calendar
import json
import re
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

from benchmark import add_filesystem_option, bundle_at, filesystem_flags


PHASES = ["spawn", "setup", "loader", "wait", "release"]
MARKS = ["Go code running", "creating loader", "loader created", "start signal received", "kernel started"]


def nanos(stamp):
    match = re.fullmatch(r"([0-9T:-]+)(?:\.(\d{1,9}))?(Z|[+-]\d\d:\d\d)", stamp)
    if not match:
        raise ValueError(stamp)
    wall, fraction, zone = match.groups()
    parsed = time.strptime(wall + zone, "%Y-%m-%dT%H:%M:%S%z")
    return (calendar.timegm(parsed) - parsed.tm_gmtoff) * 10**9 + int((fraction or "").ljust(9, "0"))


def measure(cmd, log, bundle):
    before = time.time_ns()
    r = subprocess.run(cmd + ["--boot-times-log", log, "run", "--bundle", bundle, "boot"],
                       capture_output=True, timeout=30)
    after = time.time_ns()
    if r.returncode or r.stdout:
        raise RuntimeError((cmd, r.returncode, r.stdout, r.stderr))
    timeline = json.loads(log.read_bytes())
    log.unlink()
    points = {p["name"]: nanos(p["when"]) for p in timeline["midpoints"]}
    times = [nanos(timeline["start"])] + [points[k] for k in MARKS]
    end = nanos(timeline["end"])
    if timeline.get("invalidReason") or not before <= times[0] < times[-1] <= end <= after:
        raise ValueError(timeline)
    if not any(c["name"] == "root container" for c in timeline["children"]):
        raise ValueError("missing root container timeline")
    result = [b - a for a, b in zip(times, times[1:])]
    if min(result) <= 0:
        raise ValueError(times)
    return result + [end - times[0], after - before]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--runtime", default="./runb")
    p.add_argument("--runsc", default="runsc")
    p.add_argument("--iterations", type=int, default=11)
    p.add_argument("--warmup", type=int, default=2)
    add_filesystem_option(p)
    args = p.parse_args()
    if args.iterations < 1 or args.warmup < 0:
        p.error("invalid iteration count")
    with tempfile.TemporaryDirectory(prefix="rb-boot-") as tmp:
        bundle = Path(tmp)
        bundle_at(bundle, ["/bin/true"])
        commands = []
        for i, runtime in enumerate([args.runtime, args.runsc]):
            state = bundle / f"state-{i}"
            state.mkdir(mode=0o700)
            commands.append([runtime, *filesystem_flags(args.proxy), "--rootless", "--network=none",
                             "--ignore-cgroups", f"--root={state}"])
        samples = [[], []]
        for i in range(-args.warmup, args.iterations):
            for pos in (i % 2, 1 - i % 2):
                data = measure(commands[pos], bundle / "boot.json", bundle)
                if i >= 0:
                    samples[pos].append(data)
        print(f"Median milliseconds, {args.iterations} pairs, {args.proxy} filesystem")
        labels = PHASES + ["timeline", "run through exit"]
        for cmd, rows in zip(commands, samples):
            print(cmd[0], dict(zip(labels, (round(statistics.median(c) / 10**6, 4) for c in zip(*rows)))))


if __name__ == "__main__":
    main()
