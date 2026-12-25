"""Compare ordinary I/O with guest FUSE off, enabled and optionally mounted.

Run outside a guest. Timings exclude interpreter startup. /dev/zero highlights
the cost of syscall interception even with no server and no storage traffic.
"""
import argparse
import json
import statistics
import subprocess
from pathlib import Path

MOUNT = """
import concurrent.futures, ctypes, os, struct
libc = ctypes.CDLL(None, use_errno=True)
mount = b'/tmp/guest'
os.mkdir(mount)
device = os.open('/dev/fuse', os.O_RDWR)
opts = f'fd={device},rootmode=40000,user_id=0,group_id=0'.encode()
assert libc.mount(b'test', mount, b'fuse.test', 6, opts) == 0, ctypes.get_errno()
def answer(op, body):
    request = os.read(device, 132096)
    length, opcode, unique = struct.unpack_from('<IIQ', request)
    assert length == len(request) and opcode == op
    header = struct.pack('<IiQ', len(body) + 16, 0, unique)
    assert os.writev(device, [header, body]) == len(body) + 16
init = bytearray(64)
struct.pack_into('<IIIIHHI', init, 0, 7, 31, 131072, 0, 0, 0, 131072)
answer(26, init)
# Complete one request before timing so the connection is active.
with concurrent.futures.ThreadPoolExecutor(1) as pool:
    job = pool.submit(os.stat, mount)
    attr = bytearray(104)
    struct.pack_into('<Q', attr, 16, 101)
    struct.pack_into('<II', attr, 76, 0o40755, 2)
    answer(3, attr)
    assert job.result(2).st_ino == 101
"""
UNMOUNT = """
assert libc.umount2(mount, 0) == 0, ctypes.get_errno()
os.close(device)
"""
WORKLOAD = """
import json, os, time
times = {}
n = 4096
fd = os.open('/dev/zero', os.O_RDONLY)
for size in (4096, 131072):
    buf = bytearray(size)
    start = time.perf_counter_ns()
    for _ in range(n):
        assert os.readv(fd, [buf]) == size
    times[f'readv {size}'] = time.perf_counter_ns() - start
sink = os.open('/dev/null', os.O_WRONLY)
block = bytes(4096)
start = time.perf_counter_ns()
for _ in range(n):
    assert len(os.read(fd, 4096)) == 4096
times['read 4096'] = time.perf_counter_ns() - start
start = time.perf_counter_ns()
for _ in range(n):
    assert os.write(sink, block) == len(block)
times['write 4096'] = time.perf_counter_ns() - start
start = time.perf_counter_ns()
for _ in range(n):
    assert os.writev(sink, [block]) == len(block)
times['writev 4096'] = time.perf_counter_ns() - start
os.close(fd)
os.close(sink)
start = time.perf_counter_ns()
for _ in range(n):
    os.stat('/bin/sh')
times['stat'] = time.perf_counter_ns() - start
start = time.perf_counter_ns()
for _ in range(n):
    os.close(os.open('/dev/null', os.O_RDONLY))
times['open/close'] = time.perf_counter_ns() - start
print(json.dumps(times))
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, default=Path("runb"))
    parser.add_argument("--baseline", type=Path, help="alternate with a previous release")
    parser.add_argument("--runs", type=int, default=7)
    parser.add_argument("--mounted", action="store_true", help="also measure with a live, idle guest mount")
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")
    builds = [args.runtime] if args.baseline is None else [args.baseline, args.runtime]
    modes = ["disabled", "enabled"]
    if args.mounted:
        modes.append("mounted")
    samples = [{mode: [] for mode in modes} for _ in builds]
    for i in range(args.runs + 1):
        order = list(range(len(builds)))
        if i % 2:
            order.reverse()
        for index in order:
            start = (i + index) % len(modes)
            for mode in modes[start:] + modes[:start]:
                code = MOUNT + WORKLOAD + UNMOUNT if mode == "mounted" else WORKLOAD
                result = subprocess.check_output([
                    builds[index].resolve(), "--fuse=false" if mode == "disabled" else "--fuse=true",
                    "do", "python3", "-ISB", "-c", code], timeout=30)
                if i:
                    samples[index][mode].append(json.loads(result))
    print(f"Median ms per 4096 iterations across {args.runs} runs")
    for binary, sample in zip(builds, samples):
        print(binary)
        print(f"{'operation':16s}", *(f"{mode:>10s}" for mode in modes), "enabled/off")
        for name in sample["disabled"][0]:
            ms = [statistics.median(t[name] for t in sample[mode]) / 1e6 for mode in modes]
            print(f"{name:16s}", *(f"{v:10.3f}" for v in ms), f"{ms[1]/ms[0]:10.2f}x")


if __name__ == "__main__":
    main()
