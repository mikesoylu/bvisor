"""Measure guest policy calls with many live threads and verify the results."""
import argparse
import json
from pathlib import Path
import statistics
import subprocess
import tempfile


GUEST = r"""
import ctypes as c, json, os, struct, sys, threading, time
lib = c.CDLL(None, use_errno=True)
lib.syscall.restype = c.c_long
count, loops = map(int, sys.argv[1:])
mask = c.c_ulong(1)
attr = c.create_string_buffer(struct.pack("<IIQiIQQQ", 48, 3, 0, 8, 0, 0, 0, 0))
serial = lib.syscall(250, 1, b"thread test")
assert serial > 0

def prepare():
    assert lib.syscall(314, 0, attr, 0) == 0
    assert lib.syscall(238, 2, c.byref(mask), 64) == 0
    assert lib.syscall(250, 0, -3, 0) == serial

def exercise():
    assert os.sched_getscheduler(0) == 3
    assert lib.syscall(250, 0, -3, 0) == serial
    assert lib.syscall(238, 2, c.byref(mask), 64) == 0

prepare()
ready = threading.Barrier(count, timeout=10)
release = threading.Event()
done = []
def worker():
    prepare()
    ready.wait()
    release.wait()
    exercise()
    done.append(True)

threads = [threading.Thread(target=worker, daemon=True) for _ in range(count-1)]
for task in threads:
    task.start()
ready.wait()
results = {}
for name, operation, expected in (
    ("sched_getscheduler", lambda: os.sched_getscheduler(0), 3),
    ("keyctl", lambda: lib.syscall(250, 0, -3, 0), serial),
    ("set_mempolicy", lambda: lib.syscall(238, 2, c.byref(mask), 64), 0),
):
    for _ in range(32):
        assert operation() == expected
    start = time.perf_counter_ns()
    for _ in range(loops):
        assert operation() == expected
    results[name] = (time.perf_counter_ns()-start) / loops / 1000
release.set()
for task in threads:
    task.join()
assert len(done) == count-1
exercise()
print(json.dumps(results))
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", default="./runb")
    parser.add_argument("--compare", help="a second bvisor build")
    parser.add_argument("--threads", type=int, default=64)
    parser.add_argument("--loops", type=int, default=1000)
    parser.add_argument("--runs", type=int, default=9)
    parser.add_argument("--platform", choices=("auto", "notify", "ptrace", "systrap"), default="auto")
    args = parser.parse_args()
    if not 1 <= args.threads <= 128 or min(args.runs, args.loops) < 1:
        parser.error("use 1 to 128 threads and positive loops and runs")
    builds = [args.runtime]
    if args.compare:
        builds.append(args.compare)
    samples = {build: [] for build in builds}
    with tempfile.TemporaryDirectory(prefix="rb-policies-") as root:
        for i in range(args.runs):
            for binary in builds[::1 if i % 2 == 0 else -1]:
                cmd = [Path(binary).resolve(), "--root", root, "--platform="+args.platform,
                       "do", "python3", "-ISB", "-", str(args.threads), str(args.loops)]
                data = subprocess.check_output(cmd, input=GUEST, text=True, timeout=60)
                samples[binary].append(json.loads(data))
    for binary, values in samples.items():
        medians = {op: round(statistics.median(row[op] for row in values), 3) for op in values[0]}
        print(json.dumps(dict(runtime=binary, threads=args.threads, loops=args.loops, runs=len(values),
                              platform=args.platform, median_us=medians)))


if __name__ == "__main__":
    main()
