"""Compare verified rootfs upper exports of quiescent containers."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
from statistics import median
import subprocess
import tarfile
import tempfile
import time

from benchmark import bundle_at, install_binary


def verify(archive, expected, label, reference_stream):
    pending = set(expected)
    with archive.open("rb") as raw:
        # runsc release-20261222.0 prefixes stdout with this diagnostic.
        # Keep it in the timed output and byte count. Accept only that
        # exact line on the reference side when reading the tar stream.
        if reference_stream:
            line = (f"Serializing rootfs upper layer into a tar archive for container: {label}, "
                    f"sandbox: {label}\n").encode()
            if raw.read(len(line)) != line:
                raw.seek(0)
        with tarfile.open(fileobj=raw, mode="r:") as tf:
            for item in tf:
                if item.isdir():
                    continue
                assert item.isreg() and item.name in pending, item
                pending.remove(item.name)
                with tf.extractfile(item) as data:
                    assert data.read() == expected[item.name], item.name
    assert not pending, pending


def compare(base, programs, label, script, expected, args):
    archive = base / "upper.tar"
    latencies = [[], []]
    allocations = [[], []]
    lengths = [[], []]
    with ExitStack() as cleanup:
        for command in programs:
            subprocess.run([*command, "run", "--detach", "--bundle", base, label], check=True,
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=30)
            cleanup.callback(subprocess.run, [*command, "delete", "--force", label], timeout=30)
            subprocess.run([*command, "exec", label, "/bin/sh", "-ec", script], check=True, timeout=60)
        for i in range(-args.warmup, args.runs):
            for which in (i % 2, 1 - i % 2):
                cmd = [*programs[which], "tar", "rootfs-upper"]
                start = time.perf_counter_ns()
                if args.stream:
                    with archive.open("xb") as out:
                        result = subprocess.run([*cmd, label], stdout=out, stderr=subprocess.PIPE, timeout=60)
                else:
                    result = subprocess.run([*cmd, "--file", archive, label], capture_output=True, timeout=60)
                elapsed = (time.perf_counter_ns() - start) / 1e6
                if result.returncode:
                    raise RuntimeError(result)
                if i >= 0:
                    latencies[which].append(elapsed)
                    allocations[which].append(archive.stat().st_blocks // 2)
                    lengths[which].append(archive.stat().st_size)
                verify(archive, expected, label, which == 1 and args.stream)
                archive.unlink()
    values = [f"{median(t):8.3f} ms {median(a):8.0f} KiB {median(n):10.0f} bytes"
              for t, a, n in zip(latencies, allocations, lengths)]
    print(f"{label:8} " + "   ".join(values), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", default="./runb")
    parser.add_argument("--runsc", default="runsc")
    parser.add_argument("--runs", type=int, default=15)
    parser.add_argument("--warmup", type=int, default=2)
    parser.add_argument("--files", type=int, default=512)
    parser.add_argument("--mib", type=int, default=32)
    parser.add_argument("--stream", action="store_true", help="redirect stdout to the archive")
    args = parser.parse_args()
    if min(args.runs, args.files, args.mib) <= 0 or args.warmup < 0:
        parser.error("invalid sample count or workload size")
    with tempfile.TemporaryDirectory(prefix="rb-export-") as tmp:
        base = Path(tmp)
        root = base / "rootfs"
        spec = bundle_at(base, ["/bin/sleep", "600"])
        spec["root"]["readonly"] = False
        (base / "config.json").write_text(json.dumps(spec))
        install_binary(root, "/bin/dd")
        programs = []
        for i, runtime in enumerate((args.runtime, args.runsc)):
            print(runtime, subprocess.check_output([runtime, "--version"], text=True).splitlines()[0])
            programs.append([runtime, "--rootless", "--ignore-cgroups", "--network=none",
                             "--overlay2=root:memory", f"--root={base / str(i)}"])
        output = "stdout" if args.stream else "--file"
        print(f"Median of {args.runs} {output} exports, elapsed time, allocation and length, in argument order")
        small = {f"./file{i}": f"content {i}\n".encode() for i in range(args.files)}
        compare(base, programs, "small",
                f'i=0; while [ "$i" -lt {args.files} ]; do echo content "$i" >"/file$i"; i=$((i+1)); done',
                small, args)
        dense = bytes(range(256)) * (4096 * args.mib)
        (root / "input").write_bytes(dense)
        compare(base, programs, "dense", "cat /input >/file", {"./file": dense}, args)
        sparse = b"first\n" + bytes(len(dense) - 11) + b"last\n"
        compare(base, programs, "sparse", "echo first >/file; echo last | "
                f"dd of=/file bs=1 seek={len(dense) - 5} status=none", {"./file": sparse}, args)


if __name__ == "__main__":
    main()
