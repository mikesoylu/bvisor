"""Exercise the EROFS user attribute reader with mkfs.erofs images."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from benchmark import add_filesystem_option, filesystem_flags
from compare import fixture


def image_attributes(args, work):
    bundle, spec = fixture(work)
    root = bundle / "rootfs"
    (root / "volume").mkdir()
    volume = work / "volume"
    volume.mkdir()
    (volume / "file").write_bytes(b"stream" * 40000)
    (volume / "other").write_bytes(b"other")
    os.link(volume / "file", volume / "alias")
    (root / "link").symlink_to("/volume/file")
    host = work / "host"
    host.write_bytes(b"input")
    os.setxattr(host, "user.host", b"private")
    (root / "host").touch()
    spec["mounts"].append({"type": "bind", "source": str(host), "destination": "/host", "options": ["bind", "ro"]})
    os.setxattr(root / "bin/true", "user.root", b"hello")
    for path in (volume, volume / "file", volume / "other"):
        os.setxattr(path, b"user.common", b"test\x00value")
    for key, value in [(b"user.empty", b""), (b"user.raw-\xff", b"raw\xff"),
                       (b"user.long", bytes(range(256)) * 20),
                       (b"user.overlay.opaque", b"y"), (b"user.bvisor.input", b"x" * 32)]:
        os.setxattr(volume / "file", key, value)
    main = work / "root.erofs"
    extra = work / "extra.erofs"
    subprocess.run([args.mkfs, "--quiet", "--all-root", "-x255", main, root], check=True, timeout=30)
    spec["mounts"].append({"type": "erofs", "source": str(extra), "destination": "/volume", "options": ["ro"]})
    spec["annotations"] = {"dev.gvisor.spec.rootfs.type": "erofs",
                           "dev.gvisor.spec.rootfs.source": str(main)}
    spec["root"]["path"] = "placeholder"
    (bundle / "placeholder").mkdir()
    spec["process"]["args"][-1] = r"""
import ctypes, errno, os
lib = ctypes.CDLL(None, use_errno=True)
def expect(error, f, *args):
    try:
        f(*args)
    except OSError as e:
        assert e.errno == error, (args, error, e)
    else:
        raise AssertionError(args)
assert os.listxattr("/host") == []
expect(errno.ENODATA, os.getxattr, "/host", "user.host")
assert os.getxattr("/bin/true", "user.root") == b"hello"
assert os.listxattr("/volume") == ["user.common"]
assert os.getxattr("/volume/other", "user.common") == b"test\x00value"
os.chdir("/volume")
entries = {b"user.common": b"test\x00value", b"user.empty": b"",
           b"user.raw-\xff": b"raw\xff", b"user.long": bytes(range(256)) * 20}
fd = os.open("alias", os.O_RDONLY)
for path in ("file", "/link", fd):
    names = set(map(os.fsencode, os.listxattr(path)))
    assert names == set(entries), names
    for name, expected in entries.items():
        assert os.getxattr(path, name) == expected, (path, name)
    for name in ("user.bvisor.input", "user.overlay.opaque", "security.capability", "user.missing"):
        expect(errno.ENODATA, os.getxattr, path, name)
    expect(errno.EROFS, os.setxattr, path, "user.new", b"data")
    expect(errno.EROFS, os.removexattr, path, "user.empty")
assert os.listxattr("/link", follow_symlinks=False) == []
expect(errno.ENODATA, os.getxattr, "/bin/true", "user.common")
size = sum(len(name) + 1 for name in entries)
assert lib.listxattr(b"file", None, 0) == size
identity = ctypes.create_string_buffer(32)
assert lib.getxattr(b"file", b"user.bvisor.input", identity, 32) == -1
assert ctypes.get_errno() == errno.ENODATA and identity.raw == bytes(32)
assert lib.getxattr(b"file", b"user.long", None, 0) == 5120
buf = ctypes.create_string_buffer(b"keep")
assert lib.listxattr(b"file", buf, 1) == -1 and ctypes.get_errno() == errno.ERANGE
assert lib.getxattr(b"file", b"user.long", buf, 1) == -1 and ctypes.get_errno() == errno.ERANGE
assert buf.value == b"keep" and os.read(fd, 6) == b"stream"
assert open("file", "rb").read() == b"stream" * 40000
os.close(fd)
"""
    (bundle / "config.json").write_text(json.dumps(spec))
    flags = [f for f in filesystem_flags(args.proxy) if f != "--overlay2=none"]
    prefixes = ["--xattr-prefix=user.com", "--xattr-prefix=user.raw-",
                "--xattr-prefix=user.over", "--xattr-prefix=user.run_", "--xattr-prefix=user.empty"]
    for tolerance, opts in [(0, ["-zlz4"]), (2, ["-zlz4"]), (255, ["-zlz4"]),
                            (255, prefixes), (2, ["-b512", "-zlz4", *prefixes]),
                            (0, ["-zzstd", "-Eall-fragments", *prefixes])]:
        subprocess.run([args.mkfs, "--quiet", "--all-root", *opts, f"-x{tolerance}", extra, volume],
                       check=True, timeout=30)
        subprocess.run([args.runtime, "--rootless", "--ignore-cgroups", "--network=none",
                        f"--root={work / 'bvisor'}", *flags, "--overlay2=none", "run",
                        "--bundle", bundle, "attributes"], timeout=30, check=True)
        print(f"bvisor {args.proxy} EROFS user attributes -x{tolerance} {' '.join(opts)} passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", default="./runb")
    parser.add_argument("--mkfs", default="mkfs.erofs")
    add_filesystem_option(parser)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="rb-erofs-attrs-") as tmp:
        image_attributes(args, Path(tmp))


if __name__ == "__main__":
    main()
