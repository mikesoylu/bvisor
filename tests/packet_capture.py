"""Compare packet logging overhead on a sandbox-local ICMP echo workload."""
import argparse
import json
from pathlib import Path
import statistics
import subprocess
import tempfile


GUEST = r"""
import socket, sys, time
count, size = map(int, sys.argv[1:])
body = b'x' * size
with socket.socket(2, 2, 1) as sock:
    sock.settimeout(5)
    for i in range(-32, count):
        if i == 0:
            start = time.perf_counter_ns()
        seq = (i & 65535).to_bytes(2, 'big')
        sock.sendto(b'\x08' + bytes(5) + seq + body, ('192.0.2.1', 0))
        packet = sock.recv(65535)
        if packet[0] or packet[6:8] != seq or packet[8:] != body:
            raise RuntimeError('echo payload changed')
    print((time.perf_counter_ns() - start) / count / 1000)
"""


def sample(runtime, mode, args):
    with tempfile.TemporaryDirectory(prefix="rb-echo-") as folder:
        base = Path(folder)
        cmd = [runtime, "--root", base / "state", "--network=sandbox"]
        subprocess.run([*cmd, "spec", "-b", folder, "--", "python3", "-ISB", "-c", GUEST,
                        str(args.count), str(args.size)], check=True, timeout=10)
        path = base / "config.json"
        spec = json.loads(path.read_text())
        spec["root"] = {"path": "/", "readonly": True}
        path.write_text(json.dumps(spec))
        flags = []
        if mode == "headers":
            flags = ["--log-packets", "--debug-log", base / "headers"]
        if mode == "pcap":
            flags = ["--pcap-log", base / "echo.pcap"]
        try:
            result = subprocess.check_output([*cmd, *flags, "run", "-d", "-b", folder, "bench"],
                                             timeout=45, text=True, stderr=subprocess.DEVNULL)
            status = json.loads(subprocess.check_output([*cmd, "wait", "bench"], timeout=10))
            info = json.loads(subprocess.check_output([*cmd, "debug", "bench"], timeout=10))
            if status["exitStatus"] or info["packetLogError"]:
                raise RuntimeError((status, info))
            recorded = info["packetsLogged"]
            lost = info["packetsDropped"]
            if mode != "off" and recorded + lost < (args.count + 32) * 2:
                raise RuntimeError("missing packet observations")
            return float(result), recorded, lost
        finally:
            subprocess.run([*cmd, "delete", "-f", "bench"], timeout=10, check=False)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--runtime", default="./runb")
    p.add_argument("--compare")
    p.add_argument("--count", type=int, default=1024)
    p.add_argument("--size", type=int, default=1024)
    p.add_argument("--runs", type=int, default=11)
    p.add_argument("--mode", choices=["off", "headers", "pcap"], default="headers")
    args = p.parse_args()
    if args.runs < 1 or args.count < 1 or not 0 <= args.size <= 65507:
        p.error("expected positive runs and count, and an echo body of 0 to 65507 bytes")
    binaries = [args.runtime] + ([args.compare] if args.compare else [])
    results = [[] for _ in binaries]
    for run in range(args.runs):
        order = range(len(binaries))
        for i in reversed(order) if run % 2 else order:
            results[i].append(sample(binaries[i], args.mode, args))
    for binary, rows in zip(binaries, results):
        times, written, dropped = zip(*rows)
        print(f"{binary} mode={args.mode} runs={args.runs} count={args.count} size={args.size} "
              f"median={statistics.median(times):.3f} us/echo logged={sum(written)} dropped={sum(dropped)}")


if __name__ == "__main__":
    main()
