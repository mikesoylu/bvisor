"""Verify bidirectional rootfs upper-layer exchange with a local runsc."""
import argparse
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile

from benchmark import add_filesystem_option, filesystem_flags, install_binary
from compare import fixture


def exchange(work, binaries, proxy, precise=False):
    bundle, spec = fixture(work)
    spec["process"]["args"] = ["/bin/sleep", "60"]
    spec["root"]["readonly"] = False
    config = bundle / "config.json"
    config.write_text(json.dumps(spec))
    root = bundle / "rootfs"
    for name in ["mkdir", "ln", "mkfifo", "rm", "touch", "stat"]:
        install_binary(root, "/bin/" + name)
    (root / "before").write_text("original")
    (root / "opaque").mkdir()
    (root / "opaque/hidden").write_text("original")
    directory = "opaque-" + "q" * 148
    deleted = "removed-" + "r" * 193
    deep = f"/{directory}/" + "p" * 150
    attrs = f"""
import os, sys
gap = '{deep}/sparse'
size = 8388633
if sys.argv[1] == 'set':
    with open(gap, 'wb') as f:
        for i in range(101):
            f.seek(i * 65536 + 31)
            f.write(bytes([i + 1]))
        f.truncate(size)
    os.link(gap, '/sparse-link')
    os.link('/link', '{deep}/same-link', follow_symlinks=False)
    os.symlink('../missing', '/dangling')
    os.link('/dangling', '/other-link', follow_symlinks=False)
    with open('/only-holes', 'wb') as f:
        f.truncate(size)
else:
    assert os.path.samefile(gap, '/sparse-link')
    for a, b, target in [('/link', '{deep}/same-link', '/sub/file'),
                         ('/dangling', '/other-link', '../missing')]:
        assert os.lstat(a).st_ino == os.lstat(b).st_ino and os.lstat(a).st_nlink == 2
        assert os.readlink(a) == os.readlink(b) == target
    assert os.path.getsize(gap) == os.path.getsize('/only-holes') == size
    with open('/only-holes', 'rb') as f:
        assert f.read(1) == bytes(1)
        f.seek(-1, 2)
        assert f.read(2) == bytes(1)
    with open(gap, 'rb') as f:
        for i in range(101):
            f.seek(i * 65536 + 30)
            assert f.read(3) == bytes([0, i + 1, 0])
        assert f.read() == bytes(size - (100 * 65536 + 33))
pairs = [('/sub/file', 'user.empty', b''),
         (gap, 'user.sparse', b'map'),
         ('/alias', 'user.binary', bytes(range(256)) * 41),
         ('/{directory}', 'user.directory', b'line1\\nline2'),
         ('{deep}/data', 'user.long', b'a=b\\x00c')]
for path, key, data in pairs:
    if sys.argv[1] == 'set':
        os.setxattr(path, key, data)
    else:
        assert os.getxattr(path, key) == data, (path, key)
if sys.argv[1] == 'get':
    assert os.getxattr('/alias', 'user.empty') == b''
    assert os.getxattr('{deep}/alias', 'user.long') == b'a=b\\x00c'
"""
    (root / deleted).write_text("original")
    (root / directory).mkdir()
    (root / directory / "hidden").write_text("original")

    def run(which, *args, check=True, capture=False):
        # runsc refuses a root overlay on a shared root. Exercise run-bvisor
        # shared mode against runsc's exclusive gofer in that case.
        access = "exclusive" if which == "runsc" and proxy == "shared" else proxy
        options = [flag for flag in filesystem_flags(access) if flag != "--overlay2=none"]
        if precise and args[0] == "run" and args[-1] == "source":
            options.append("--tar-timestamp-resolution=nanoseconds")
        cmd = [binaries[which], "--rootless", "--ignore-cgroups", "--network=none",
               f"--root={work / which}", *options, "--overlay2=root:memory", *args]
        return subprocess.run(cmd, stdin=subprocess.DEVNULL, timeout=20, check=check,
                              stdout=subprocess.PIPE if capture else subprocess.DEVNULL)

    for source in binaries:
        archive = work / f"{source}.tar"
        try:
            run(source, "run", "--bundle", bundle, "--detach", "source")
            run(source, "exec", "source", "/bin/sh", "-ec",
                "mkdir /sub; echo saved >/sub/file; ln /sub/file /alias; ln -s /sub/file /link; "
                "mkfifo /fifo; rm /before; rm -rf /opaque; mkdir /opaque; echo new >/opaque/file; "
                f"rm /{deleted}; rm -rf /{directory}; mkdir /{directory} {deep}; "
                f"echo deep >{deep}/data; ln {deep}/data {deep}/alias; "
                f"ln -s {deep}/alias {deep}/link; mkfifo {deep}/fifo; "
                f"touch -d @1700000000.723456789 {deep}/data /{directory}")
            run(source, "exec", "source", "/usr/bin/python3", "-ISB", "-c", attrs, "set")
            run(source, "tar", "rootfs-upper", "--file", archive, "source")
            with tarfile.open(archive) as tf:
                sparse = [e for e in tf if e.isreg() and e.size == 8388633]
                assert len(sparse) == 2
                assert all(e.pax_headers.get("GNU.sparse.major") == "1" for e in sparse)
                assert sorted(len(e.sparse) for e in sparse) == [1, 102]
                assert archive.stat().st_size < 600000
        finally:
            run(source, "delete", "--force", "source", check=False)

    spec["process"]["args"] = ["/bin/sh", "-ec",
        "test /alias -ef /sub/file; test -p /fifo; test ! -e /before; test ! -e /opaque/hidden; "
        f"test ! -e /{deleted}; test ! -e /{directory}/hidden; test -p {deep}/fifo; "
        f"test {deep}/alias -ef {deep}/data; cat /link /opaque/file {deep}/link; "
        f"TZ=UTC0 stat -c %y {deep}/alias /{directory}; "
        "echo transient >/written; cat /sys/devices/virtual/dmi/id/product_name; "
        "exec /usr/bin/python3 -ISB -c \"$1\" get", "sh", attrs]
    for source, target in (("bvisor", "runsc"), ("runsc", "bvisor")):
        spec["annotations"] = {"dev.gvisor.tar.rootfs.upper": str(work / f"{source}.tar"),
                               "dev.gvisor.dmi.product-name": "fixture"}
        config.write_text(json.dumps(spec))
        try:
            result = run(target, "--allow-rootfs-tar-annotation", "run", "--bundle", bundle, "imported",
                         capture=True)
            stamp = (b"2023-11-14 22:13:20.723456789 +0000\n" if precise
                     else b"2023-11-14 22:13:21.000000000 +0000\n")
            assert result.stdout == b"saved\nnew\ndeep\n" + stamp * 2 + b"fixture\n", result
        finally:
            run(target, "delete", "--force", "imported", check=False)
        assert (root / "before").read_text() == "original"
        assert (root / "opaque/hidden").read_text() == "original"
        assert (root / deleted).read_text() == "original"
        assert (root / directory / "hidden").read_text() == "original"
        assert not (root / deep[1:]).exists()
        assert not (root / "written").exists() and not (root / "sub").exists()
        ref = "exclusive" if proxy == "shared" else proxy
        precision = "ns" if precise else "s"
        print(f"{source} to {target} upper archive passed (bvisor {proxy}, runsc {ref}, {precision})")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", default="./runb")
    parser.add_argument("--runsc", default="runsc")
    add_filesystem_option(parser)
    args = parser.parse_args()
    for precise in (False, True):
        with tempfile.TemporaryDirectory(prefix="rb-upper-") as tmp:
            exchange(Path(tmp), {"bvisor": args.runtime, "runsc": args.runsc}, args.proxy, precise)


if __name__ == "__main__":
    main()
