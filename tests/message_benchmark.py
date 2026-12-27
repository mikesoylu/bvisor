"""Median time per System V FIFO receive, excluding startup and sends."""
import argparse
import statistics

from compare_ipc import linux_probe, probe


def drain(ipc_only=True):
    import ctypes as c
    import json
    import time

    assert ipc_only
    lib = c.CDLL(None, use_errno=True)
    packet = c.c_long(1)
    nowait = 2048
    samples = {}
    for depth in (32, 1024, 4096, 16384):
        queue = lib.msgget(0, 0o600)
        assert queue >= 0, c.get_errno()
        try:
            for _ in range(depth):
                assert lib.msgsnd(queue, c.byref(packet), 0, nowait) == 0, (depth, c.get_errno())
            start = time.perf_counter_ns()
            for _ in range(depth):
                assert lib.msgrcv(queue, c.byref(packet), 0, 0, nowait) == 0, (depth, c.get_errno())
            samples[depth] = (time.perf_counter_ns() - start) / 1000 / depth
        finally:
            assert lib.msgctl(queue, 0, None) == 0, c.get_errno()
    print(json.dumps(samples))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", default="./runb")
    parser.add_argument("--baseline", help="an earlier runb binary")
    parser.add_argument("--runsc")
    parser.add_argument("--platform", choices=("systrap", "ptrace", "notify"))
    parser.add_argument("--runs", type=int, default=5)
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")

    targets = [("Linux", None, None)]
    if args.runsc:
        targets.append(("runsc", args.runsc, None))
    if args.baseline:
        targets.append(("baseline", args.baseline, args.platform))
    targets.append(("runb", args.runtime, args.platform))
    results = {name: [] for name, _, _ in targets}
    for i in range(args.runs):
        for name, binary, platform in targets if i % 2 == 0 else reversed(targets):
            if binary is None:
                row = linux_probe(1024, False, observer=drain)
            else:
                row = probe(binary, platform, 1024, False, ipc_only=True, observer=drain)
            results[name].append(row)

    print(f"Median microseconds per receive over {args.runs} runs")
    print("depth", *results, sep="\t")
    for depth in results["Linux"][0]:
        medians = [statistics.median(row[depth] for row in rows) for rows in results.values()]
        print(depth, *(f"{value:.2f}" for value in medians), sep="\t")


if __name__ == "__main__":
    main()
