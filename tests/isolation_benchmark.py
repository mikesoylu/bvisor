"""Compare launch, credential, filesystem and loopback costs between runb builds."""
import argparse
import json
from pathlib import Path
import statistics
import subprocess
import tempfile
import time


# Exclude interpreter and container startup from the operation measurements.
# One sender, one receiver and a single outstanding message keep the test
# independent of guest thread scheduling. A TCP read can return fewer bytes.
GUEST = r"""
import ctypes, errno, json, os, socket, time
clock = time.perf_counter_ns
times = {}
uid = os.getuid()
lib = ctypes.CDLL(None, use_errno=True)
for name, call in (
    ('getuid', os.getuid),
    ('getgid', os.getgid),
    ('getresuid', os.getresuid),
    ('getgroups, count', lambda: lib.getgroups(0, None)),
):
    expected = call()
    assert expected != -1
    start = clock()
    for _ in range(2048):
        assert call() == expected
    times[name] = (clock() - start) / 2048
for name, call, argument, result in (
    ('setuid, unchanged', lib.setuid, uid, 0),
    ('setuid, unmapped', lib.setuid, uid ^ 1, -1),
    ('setfsuid, query', lib.setfsuid, -1, uid),
):
    start = clock()
    for _ in range(2048):
        assert call(argument) == result
    times[name] = (clock() - start) / 2048
    if result < 0:
        assert ctypes.get_errno() == errno.EINVAL
assert os.getuid() == uid
block = b'x' * 4096
fd = os.open('/tmp/data', os.O_CREAT | os.O_RDWR, 0o600)
assert os.write(fd, block) == len(block)
start = clock()
for _ in range(16384):
    assert os.pwrite(fd, block, 0) == len(block)
    assert os.pread(fd, len(block), 0) == block
times['pread + pwrite, 4 KiB'] = (clock() - start) / 16384
os.close(fd)
start = clock()
for _ in range(2048):
    os.close(os.open('/tmp/data', os.O_RDONLY))
    assert os.stat('/tmp/data').st_size == len(block)
times['open + close + stat'] = (clock() - start) / 2048
start = clock()
for _ in range(4096):
    socket.socket(socket.AF_INET, socket.SOCK_STREAM).close()
times['TCP socket + close'] = (clock() - start) / 4096
for name, kind in [('TCP', socket.SOCK_STREAM), ('UDP', socket.SOCK_DGRAM)]:
    with socket.socket(socket.AF_INET, kind) as server, socket.socket(socket.AF_INET, kind) as sender:
        server.bind(('127.0.0.1', 0))
        if kind == socket.SOCK_STREAM:
            server.listen(1)
            sender.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sender.connect(server.getsockname())
        receiver = server.accept()[0] if kind == socket.SOCK_STREAM else server
        with receiver:
            start = clock()
            for _ in range(8192):
                sender.sendall(block)
                assert receiver.recv(len(block), socket.MSG_WAITALL) == block
            times[name + ' loopback, 4 KiB'] = (clock() - start) / 8192
print(json.dumps(times))
"""


def sample(command):
    start = time.perf_counter_ns()
    # With no pipe, subprocess.wait(timeout) polls at increasing sleep
    # intervals on supported Python versions and quantizes launch times.
    # Wait for the launcher's stdout to close before reaping it.
    subprocess.run([*command, "/bin/true"], stdout=subprocess.PIPE, check=True, timeout=10)
    launch = time.perf_counter_ns() - start
    result = subprocess.check_output([*command, "python3", "-ISB", "-c", GUEST], timeout=30)
    return {"launch /bin/true": launch, **json.loads(result)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--runtime", type=Path, default=Path("./runb"))
    parser.add_argument("--runs", type=int, default=15)
    parser.add_argument("--network", choices=["none", "sandbox"], default="none")
    parser.add_argument("--cgroup-root", type=Path)
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("runs must be positive")
    samples = [[], []]
    with tempfile.TemporaryDirectory(prefix="bvisor-perf-") as state:
        commands = []
        for binary in (args.baseline, args.runtime):
            cmd = [binary.resolve(), "--root", state, "--network=" + args.network]
            if args.cgroup_root:
                cmd.extend(["--cgroup-root", args.cgroup_root])
            commands.append([*cmd, "do"])
        for i in range(args.runs + 1):
            for index in ([0, 1] if i % 2 else [1, 0]):
                result = sample(commands[index])
                if i:
                    samples[index].append(result)
    print(f"Median of {args.runs} alternating runs after warmup, network={args.network}")
    print(f"{'Workload':<26} {'Baseline':>12} {'Current':>12} {'Change':>10}")
    for name in samples[0][0]:
        before, after = [statistics.median(row[name] for row in build) for build in samples]
        unit, factor = ("ms", 1e6) if name.startswith("launch") else ("us", 1e3)
        print(f"{name:<26} {before/factor:9.3f} {unit} {after/factor:9.3f} {unit} {after/before-1:+9.1%}")


if __name__ == "__main__":
    main()
