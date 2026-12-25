"""Time verified statistics requests against live bvisor supervisors."""
import argparse
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import socket
import statistics
import subprocess
import tempfile
import time

from shim_cases import message


GUEST = """
import os,sys,time
for _ in range(int(sys.argv[1])-1):
    if os.fork() == 0:
        break
time.sleep(180)
"""


@contextmanager
def container(runtime, processes, cgroup_root):
    with tempfile.TemporaryDirectory(prefix="bvisor-stats-") as tmp:
        path = Path(tmp)
        bundle = path / "bundle"
        bundle.mkdir()
        command = [runtime, "--root", path / "state"]
        command += ["--cgroup-root", cgroup_root] if cgroup_root else ["--ignore-cgroups"]
        subprocess.run(command + ["spec", "-b", bundle, "--", "python3", "-ISB", "-c", GUEST,
                                  str(processes)], check=True, timeout=10)
        config = bundle / "config.json"
        data = json.loads(config.read_text())
        data["root"]["path"] = "/"
        config.write_text(json.dumps(data))
        try:
            subprocess.run(command + ["run", "-d", "-b", bundle, "job"], check=True, timeout=10,
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            endpoint = str(path / "state/job/control")
            for _ in range(200):
                if count("usage", request(endpoint, b'{"op":"usage"}')) == processes:
                    break
                time.sleep(.01)
            else:
                raise RuntimeError("guest process count did not stabilize")
            yield endpoint
        finally:
            subprocess.run(command + ["delete", "--force", "job"], timeout=10, check=False)


def request(endpoint, data):
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
        client.settimeout(5)
        client.connect(endpoint)
        client.sendall(data)
        return client.recv(131072)


def count(op, reply):
    if op == "shim-stats":
        payload = message(message(reply)[1])
        assert payload[1] == b"io.containerd.cgroups.v2.Metrics"
        return message(message(payload[2])[1])[1]
    result = json.loads(reply)
    assert not result.get("error"), result
    text = result["output"]
    if op == "usage":
        return json.loads(text)["Processes"]
    if op == "events":
        return json.loads(text)["data"]["pids"]["current"]
    return int(next(line for line in text.splitlines() if line.startswith("tasks{")).split()[-1])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", default="./runb")
    parser.add_argument("--compare", help="a second bvisor build")
    parser.add_argument("--cgroup-root", help="delegated cgroup v2 parent")
    parser.add_argument("--processes", type=int, default=32)
    parser.add_argument("--runs", type=int, default=101)
    args = parser.parse_args()
    if not 1 <= args.processes <= 64 or args.runs < 1:
        parser.error("use 1 to 64 processes and a positive run count")
    with ExitStack() as stack:
        endpoints = {runtime: stack.enter_context(container(runtime, args.processes, args.cgroup_root))
                     for runtime in filter(None, (args.runtime, args.compare))}
        results = {runtime: {} for runtime in endpoints}
        for op in ("usage", "events", "export-metrics", "shim-stats"):
            data = json.dumps({"op": op}).encode()
            samples = {runtime: [] for runtime in endpoints}
            for i in range(-8, args.runs):
                for runtime in reversed(endpoints) if i % 2 else endpoints:
                    start = time.perf_counter_ns()
                    reply = request(endpoints[runtime], data)
                    elapsed = time.perf_counter_ns() - start
                    assert count(op, reply) == args.processes, (op, runtime, reply[:100])
                    if i >= 0:
                        samples[runtime].append(elapsed)
            for runtime in endpoints:
                results[runtime][op] = round(statistics.median(samples[runtime]) / 1000, 3)
    for runtime, medians in results.items():
        print(json.dumps(dict(runtime=runtime, processes=args.processes, runs=args.runs,
                              delegated=bool(args.cgroup_root), median_us=medians)))


if __name__ == "__main__":
    main()
