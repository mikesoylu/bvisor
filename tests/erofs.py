"""Build real EROFS images and check run-bvisor and an optional runsc."""
import argparse
import json
import os
from pathlib import Path
import random
import subprocess
import tempfile

from benchmark import add_filesystem_option, bundle_at, filesystem_flags, install_binary


def image_info(path):
    import struct

    with path.open("rb") as f:
        f.seek(1024)
        sb = f.read(128)
        block = 1 << sb[12]
        count = struct.unpack_from("<I", sb, 36)[0]
        if struct.unpack_from("<I", sb, 80)[0] & 8:
            devices, table = struct.unpack_from("<HH", sb, 86)
            f.seek(table * 128)
            for _ in range(devices):
                count += struct.unpack_from("<I", f.read(128), 64)[0]
        return block, count


def image_statistics(args, work):
    from compare import fixture

    bundle, spec = fixture(work)
    root = bundle / "rootfs"
    (root / "volume").mkdir()
    volume = work / "volume"
    volume.mkdir()
    (volume / "label").write_text("mounted\n")
    (root / "link").symlink_to("/volume/label")
    paths = [work / "root.erofs", work / "extra.erofs"]
    for src, dst in zip([root, volume], paths):
        subprocess.run([args.mkfs, "--quiet", "--all-root", dst, src], timeout=30, check=True)
    spec["mounts"].append({"type": "erofs", "source": str(paths[1]), "destination": "/volume", "options": ["ro"]})
    spec["annotations"] = {"dev.gvisor.spec.rootfs.type": "erofs",
                           "dev.gvisor.spec.rootfs.source": str(paths[0])}
    spec["root"]["path"] = "placeholder"
    (bundle / "placeholder").mkdir()
    spec["process"]["args"][-1] = r"""
import ctypes as c, os, sys
lib = c.CDLL(None, use_errno=True)
root_block, root_count, extra_block, extra_count = map(int, sys.argv[1:])
magic = 0xe0f5e1e2
root, volume = (root_block, root_count), (extra_block, extra_count)


def check(nr, what, image):
    data = (c.c_ulonglong * 16)(*([0x77] * 16))
    assert lib.syscall(nr, what, data) == 0, (nr, what, c.get_errno())
    assert data[15] == 0x77
    if image:
        block, count = image
        assert list(data)[:10] == [magic, block, count, 0, 0, 0, 0, 0, 255, block], (nr, what, list(data))
        assert data[10] & 1 and not any(data[11:15])
        assert lib.syscall(nr, what, None) == -1 and c.get_errno() == 14
    else:
        assert data[0] != magic, (nr, what, list(data))


os.chdir('/volume')
for path, image in [('/', root), ('../bin/true', root), ('/volume', volume), ('label', volume),
                    ('/link', volume), ('/tmp', None), (os.__file__, None), ('/proc', None)]:
    check(137, os.fsencode(path), image)
    for flags in (os.O_RDONLY, os.O_PATH):
        orig = os.open(path, flags)
        fd = os.dup(orig)
        os.close(orig)
        check(138, fd, image)
        os.close(fd)
assert lib.syscall(138, -1, None) == -1 and c.get_errno() == 9
assert lib.syscall(137, b'/missing', None) == -1 and c.get_errno() == 2
"""
    for path in paths:
        spec["process"]["args"].extend(map(str, image_info(path)))
    (bundle / "config.json").write_text(json.dumps(spec))
    for name, runtime in (("bvisor", args.runtime), ("runsc", args.runsc)):
        if runtime:
            flags = [f for f in filesystem_flags(args.proxy) if f != "--overlay2=none"]
            subprocess.run([runtime, "--rootless", "--ignore-cgroups", "--network=none",
                            f"--root={work / name}", *flags, "--overlay2=none", "run",
                            "--bundle", bundle, "stats"], timeout=30, check=True)
            print(f"{name} {args.proxy} image statfs, fstatfs and mount identities passed")


def shim_view(args, work, target, extra, blob, expected):
    from contextlib import ExitStack
    from types import SimpleNamespace
    from shim_cases import FIFOs, field, gone, service

    # Drive the task API directly. The containerd daemon used by the
    # separate daemon tests does not supply an EROFS snapshotter.
    with ExitStack() as cleanup:
        case = SimpleNamespace(bundle=work / "shim", dir=work, cmd=[str(Path(args.runtime).resolve())],
                               addCleanup=cleanup.callback)
        case.bundle.mkdir()
        spec = json.loads((work / "bundle" / "config.json").read_text())
        spec.pop("annotations")
        spec["root"] = dict(path="rootfs", readonly=False)
        (case.bundle / "rootfs").mkdir()
        spec["process"]["args"][-1] = (
            "if (echo bad >/payload) 2>/dev/null; then exit 13; fi\n" + spec["process"]["args"][-1])
        (case.bundle / "config.json").write_text(json.dumps(spec))
        io = FIFOs(case)

        def request(*options):
            m = field(1, "erofs") + field(2, target) + field(3, "/")
            return field(2, case.bundle) + field(3, m + b"".join(field(4, o) for o in options)) + io.fields()

        with service(case, "" if args.proxy == "default" else args.proxy) as (c, _, handle, _):
            device = f"device={blob}"
            c.call("Create", request("loop", "rw", device), code=3)
            c.call("Create", request("ro", "loop", device, f"X-containerd.dmverity={extra}"), code=3)
            c.call("Create", request("ro", "loop", device))
            c.call("Start")
            io.expect(expected)
            assert c.call("Wait").get(1, 0) == 0
            c.call("Delete")
            c.call("Shutdown")
            gone(handle)


def exercise(args, work):
    bundle = work / "bundle"
    root = bundle / "rootfs"
    config = bundle / "config.json"
    program = """set -e
test /alias -ef /payload
test -L /link
cat /link /zeros /volume/label
dd if=/payload iflag=skip_bytes,count_bytes skip=131060 count=130 status=none
ls -1 /many
cat '/many/!first' /many/key-0000 /many/key-0500 /many/key-1499
"""
    spec = bundle_at(bundle, ["/bin/sh", "-ec", program])
    for cmd in ("dd", "ls", "stat"):
        install_binary(root, "/bin/" + cmd)
    (root / "volume").mkdir()
    (root / "many").mkdir()
    names = ["!first"] + [f"key-{i:04}" for i in range(1500)]
    for name in names:
        (root / "many" / name).write_text(name + "\n")
    body = bytes(range(256)) * 512 + b"inline tail\n"
    sparse = b"A" * 8192 + bytes(8192) + b"Z" * 113
    (root / "zeros").write_bytes(sparse)
    (root / "payload").write_bytes(body)
    os.link(root / "payload", root / "alias")
    os.symlink("/alias", root / "link")
    volume = work / "volume"
    volume.mkdir()
    (volume / "label").write_text("mounted\n")
    extra = work / "extra.erofs"

    def image(src, dst, *flags):
        subprocess.run([args.mkfs, "--quiet", "--all-root", *flags, dst, src], timeout=30, check=True)

    image(volume, extra)
    expected = (body + sparse + b"mounted\n" + body[131060:] + ("\n".join(names) + "\n").encode()
                + b"!first\nkey-0000\nkey-0500\nkey-1499\n")
    spec["mounts"].append({"type": "erofs", "source": str(extra), "destination": "/volume", "options": ["ro"]})
    # An empty placeholder catches fallback to root.path.
    target = work / "fixture.erofs"
    spec["annotations"] = {"dev.gvisor.spec.rootfs.type": "erofs",
                           "dev.gvisor.spec.rootfs.source": str(target)}
    spec["root"]["path"] = "placeholder"
    (bundle / "placeholder").mkdir()
    config.write_text(json.dumps(spec))
    flags = [f for f in filesystem_flags(args.proxy) if f != "--overlay2=none"]
    runtimes = [("bvisor", args.runtime)]
    if args.runsc:
        runtimes.append(("runsc", args.runsc))

    def run(runtime, name, *argv, output=None, reject=False):
        proc = subprocess.run([runtime, "--rootless", "--ignore-cgroups", "--network=none",
                               f"--root={work / name}", *flags, *argv], timeout=30,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if reject:
            assert proc.returncode != 0, (name, argv)
        else:
            assert proc.returncode == 0, (name, argv, proc.stderr)
            assert proc.stdout == output, (name, argv, len(proc.stdout), proc.stdout[-120:])

    stat_cmd = ["stat", "-f", "-c", "%t %s %S %b %f %a %l", "/link"]

    def stats():
        size, count = image_info(target)
        return f"e0f5e1e2 {size} {size} {count} 0 0 255\n".encode()

    for layout, options in [
            ("extended", ["-Eforce-inode-extended"]),
            ("compact", ["-Eforce-inode-compact", "-T1700000000"]),
            ("plain", ["-Eforce-inode-extended,noinline_data"]),
            ("plain-compact", ["-Eforce-inode-compact,noinline_data", "-T1700000000"]),
            ("chunk-blockmap", ["--chunksize=8192", "-Eforce-inode-blockmap,force-inode-compact", "-T1700000000"]),
            ("chunk-indexes", ["--chunksize=8192", "-Eforce-chunk-indexes,force-inode-extended"])]:
        image(root, target, *options)
        for name, runtime in runtimes:
            run(runtime, name, "--overlay2=none", "run", "--bundle", bundle, "reader", output=expected)
            print(f"{name} {args.proxy} {layout} root, second image, directory and file reads passed")

    # mkfs writes an index with a unified address for the data device.
    # Supply the data in the same file, never via an extra path at launch.
    blob = work / "data.blob"
    blob.touch()
    image(root, target, "--chunksize=8192", f"--blobdev={blob}")
    run(args.runtime, "bvisor", "run", "--bundle", bundle, "missing", reject=True)
    command = ["do", "--erofs", target, "--erofs-device", blob]
    run(args.runtime, "bvisor", *command, "cat", "/payload", "/zeros", output=body + sparse)
    run(args.runtime, "bvisor", "--overlay2=none", *command, *stat_cmd, output=stats())
    run(args.runtime, "bvisor", *command, "--erofs-device", blob, "true", reject=True)
    run(args.runtime, "bvisor", "do", "--erofs-device", blob, "true", reject=True)
    invalid = work / "short"
    invalid.write_bytes(b"bad")
    link = work / "link"
    link.symlink_to(blob)
    for wrong in (invalid, link, "/dev/null", root):
        run(args.runtime, "bvisor", "do", "--erofs", target, "--erofs-device", wrong, "true", reject=True)
    shim_view(args, work, target, extra, blob, expected)
    print(f"bvisor {args.proxy} external data file and read-only shim EROFS view passed")
    with target.open("ab") as f:
        f.write(blob.read_bytes())
    blob.unlink()
    for name, runtime in runtimes:
        run(runtime, name, "--overlay2=none", "run", "--bundle", bundle, "unified", output=expected)
        print(f"{name} {args.proxy} chunk indexes with an appended data device passed")
    spec["process"]["args"] = ["/bin/" + stat_cmd[0], *stat_cmd[1:]]
    config.write_text(json.dumps(spec))
    for name, runtime in runtimes:
        run(runtime, name, "--overlay2=none", "run", "--bundle", bundle, "capacity", output=stats())
    spec["process"]["args"] = ["/bin/sh", "-ec", program]

    for size in (512, 1024, 2048, 4096):
        image(root, target, f"-b{size}", "-T1700000000")
        run(args.runtime, "bvisor", "do", "--erofs", target, "/bin/sh", "-ec",
            "cat /payload; echo changed >/payload; cat /payload", output=body + b"changed\n")
        run(args.runtime, "bvisor", "--overlay2=none", "do", "--erofs", target, "cat", "/link", output=body)
        run(args.runtime, "bvisor", "--overlay2=none", "do", "--erofs", target, *stat_cmd, output=stats())
    print(f"bvisor {args.proxy} do --erofs 512 through 4096 byte blocks and copy-on-write passed")
    # Mix plain blocks with highly compressible runs spanning many FUSE
    # requests. Exercise the same data through an image root and a mount.
    rng = random.Random(2026)
    mixed = (b"".join(rng.randbytes(33000) + bytes([n]) * 70000 for n in range(7))
             + b"Z" * 1113764 + rng.randbytes(57347))
    (root / "mixed").write_bytes(mixed)
    (volume / "other").write_bytes(mixed[::-1])
    image(volume, extra, "-zlz4", "-C16384")
    spec["process"]["args"][-1] = (program + "cat /mixed /volume/other\n"
        "dd if=/mixed iflag=skip_bytes,count_bytes skip=684057 count=58999 status=none\n")
    config.write_text(json.dumps(spec))
    for options in (["-zlz4"], ["-zlz4hc", "-Elegacy-compress"], ["-zlz4", "-Eztailpacking"],
                    ["-zlz4", "-b512"], ["-zlz4", "-b2048", "-C32768", "-Eztailpacking"],
                    ["-zlz4", "-Eforce-inode-compact", "-T1700000000", "-C65536"],
                    ["-zdeflate"], ["-zlibdeflate"], ["-zdeflate", "-b512", "-C32768", "-Eztailpacking"],
                    ["-zdeflate", "-Elegacy-compress"], ["-zlibdeflate", "-C65536", "-Eztailpacking"],
                    ["-zdeflate:lz4", "-b2048", "-C32768"], ["-zlz4:deflate"],
                    ["-zzstd"], ["-zzstd", "-b512"], ["-zzstd", "-C65536", "-Eztailpacking"],
                    ["-zzstd,dictsize=16384", "-b2048", "-Elegacy-compress"],
                    ["-zzstd:lz4"], ["-zzstd:deflate:lz4", "-C32768"],
                    ["-zzstd", "-Efragments"], ["-zzstd", "-Eall-fragments"],
                    ["-zlz4", "-Efragments"], ["-zdeflate", "-Eall-fragments"],
                    ["-zlz4", "-C32768", "-Efragments"], ["-zlz4", "-Efragments,legacy-compress"],
                    ["-zlz4", "-b512", "-Efragments"], ["-zdeflate", "-Efragments"],
                    ["-zlz4", "-Eall-fragments"], ["-zlibdeflate", "-C65536", "-Efragments"]):
        image(root, target, *options)
        run(args.runtime, "bvisor", "--overlay2=none", "run", "--bundle", bundle, "compressed",
            output=expected + mixed + mixed[::-1] + mixed[684057:743056])
        print(f"bvisor {args.proxy} {' '.join(options)} compressed images passed")
    spec["root"]["readonly"] = False
    spec["annotations"].update({"dev.gvisor.spec.rootfs.overlay": "memory",
                                "dev.gvisor.spec.rootfs.options": "size=8M"})
    spec["process"]["args"] = ["/bin/sh", "-ec", "echo private >/written; cat /written /volume/label"]
    config.write_text(json.dumps(spec))
    run(args.runtime, "bvisor", "run", "--bundle", bundle, "writer", output=b"private\nmounted\n")
    run(args.runtime, "bvisor", "--overlay2=none", "run", "--bundle", bundle, "no-override", reject=True)
    assert not (bundle / "placeholder/written").exists()
    original = target.read_bytes()
    for offset in (1024, 1028, 1104):
        damaged = bytearray(original)
        damaged[offset] ^= 1
        target.write_bytes(damaged)
        run(args.runtime, "bvisor", "do", "--erofs", target, "true", reject=True)
    # Refuse an unknown compression algorithm even without a checksum.
    damaged = bytearray(original)
    damaged[1024 + 8] &= ~1
    damaged[1024 + 84] |= 128
    target.write_bytes(damaged)
    run(args.runtime, "bvisor", "do", "--erofs", target, "true", reject=True)
    # Preserve the primary image, corrupt only its packed inode number
    # or the DEFLATE window in the final libdeflate configuration.
    assert original[1024 + 80] & 32 and original[1024 + 84] == 4
    for offset, replacement in ((96, b"\xff" * 8), (130, b"\x10")):
        damaged = bytearray(original)
        damaged[1024 + 8] &= ~1
        damaged[1024 + offset:1024 + offset + len(replacement)] = replacement
        target.write_bytes(damaged)
        run(args.runtime, "bvisor", "do", "--erofs", target, "true", reject=True)
    marker = rng.randbytes(251)
    (root / "victim").write_bytes(marker * 1500)
    image(root, target, "-zlz4")
    damaged = bytearray(target.read_bytes())
    start = damaged.index(marker) // 4096 * 4096
    assert start >= 4096
    damaged[start:start + 4096] = bytes(4096)
    target.write_bytes(damaged)
    run(args.runtime, "bvisor", "do", "--erofs", target, "cat", "/victim", reject=True)
    print(f"bvisor {args.proxy} OCI memory overlay, damaged superblock, algorithm and LZ4 block checks passed")

    # Shorten the first compressed extent when the next bytes already
    # occur at the start of another block. Exercise shared prefixes and
    # nearby data outside the reference in one read.
    image(root, target, "-T1700000000")
    # A single Zstandard source file on the secondary mount. A damaged
    # frame must fail even if it follows a readable prefix of the file.
    image(volume, extra, "-zzstd")
    spec["process"]["args"] = ["/bin/sh", "-ec", "cat /volume/other"]
    config.write_text(json.dumps(spec))
    run(args.runtime, "bvisor", "run", "--bundle", bundle, "zstd-volume", output=mixed[::-1])
    zstd = extra.read_bytes()
    frame = zstd.rindex(b"\x28\xb5\x2f\xfd")
    assert frame > 4096 and zstd[1024 + 84] == 8
    for offset, value in [(frame, 1), (1024 + 130, 1), (1024 + 131, 11)]:
        damaged = bytearray(zstd)
        damaged[1024 + 8] &= ~1
        damaged[offset] = value
        extra.write_bytes(damaged)
        run(args.runtime, "bvisor", "run", "--bundle", bundle, "broken-zstd", reject=True)
    print(f"bvisor {args.proxy} Zstandard frame, format and window checks passed")
    (volume / "other").unlink()
    unit = random.Random(43).randbytes(4000) + b"hello" * 20000
    shared = [unit * count + b"hello" * 6000 for count in (1, 2, 3)]
    for index, part in enumerate(shared):
        (volume / f"part{index}").write_bytes(part)
    spec["process"]["args"] = ["/bin/sh", "-ec",
        "cat /volume/part0 /volume/part1 /volume/part2\n"
        "dd if=/volume/part2 iflag=skip_bytes,count_bytes skip=103979 count=8289 status=none"]
    config.write_text(json.dumps(spec))
    for options in (["-zlz4", "-Ededupe"], ["-zlz4", "-Ededupe", "-C32768"],
                    ["-zdeflate", "-Ededupe"], ["-zlibdeflate", "-Ededupe"],
                    ["-zzstd", "-Ededupe"],
                    ["-zlz4", "-Ededupe,fragments"]):
        image(volume, extra, *options)
        run(args.runtime, "bvisor", "run", "--bundle", bundle, "deduplicated",
            output=b"".join(shared) + shared[2][103979:112268])
        print(f"bvisor {args.proxy} {' '.join(options)} shared extents passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", default="./runb")
    parser.add_argument("--runsc")
    parser.add_argument("--mkfs", default="mkfs.erofs")
    add_filesystem_option(parser)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="rb-statfs-") as tmp:
        image_statistics(args, Path(tmp))
    with tempfile.TemporaryDirectory(prefix="rb-erofs-") as tmp:
        exercise(args, Path(tmp))


if __name__ == "__main__":
    main()
