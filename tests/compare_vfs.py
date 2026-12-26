"""Compare file and descriptor semantics in fresh tmpfs directories on Linux, runb and runsc."""
import argparse
import inspect
import json
from pathlib import Path
import subprocess
import tempfile

from compare import fixture


def exercise():
    import errno
    import fcntl
    import json
    import os
    import stat

    results = {}

    def record(key, fn, *args, **kwargs):
        try:
            value = fn(*args, **kwargs)
        except OSError as exc:
            value = errno.errorcode.get(exc.errno, str(exc.errno))
        results[key] = value

    root = os.getcwdb()
    parent = os.open(".", os.O_DIRECTORY | os.O_RDONLY)
    os.umask(0o027)
    os.mkdir("work", 0o777)
    work = os.open("work", os.O_RDONLY | os.O_DIRECTORY)
    os.fchdir(work)
    record("directory mode", stat.S_IMODE, os.fstat(work).st_mode)
    name = b"renamed-\xff (deleted)"
    os.rename("work", name, src_dir_fd=parent, dst_dir_fd=parent)
    record("cwd after rename", lambda: os.getcwdb() == root + b"/" + name)
    fd = os.open("first", os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o666, dir_fd=work)
    record("open mode", stat.S_IMODE, os.fstat(fd).st_mode)
    record("exclusive", os.open, "first", os.O_CREAT | os.O_EXCL | os.O_RDWR)
    record("directory only", os.open, "first", os.O_RDONLY | os.O_DIRECTORY)
    record("writev", os.writev, fd, [b"abcd", b"efgh"])
    alias = os.dup(fd)
    other = os.open("first", os.O_RDONLY)
    record("dup cloexec", os.get_inheritable, alias)
    os.set_inheritable(alias, True)
    record("separate slot flags", lambda: [os.get_inheritable(x) for x in (fd, alias)])
    fcntl.fcntl(alias, fcntl.F_SETFL, os.O_APPEND)
    record("shared status flags", lambda: [bool(fcntl.fcntl(x, fcntl.F_GETFL) & os.O_APPEND)
                                         for x in (fd, alias, other)])
    fcntl.fcntl(fd, fcntl.F_SETFL, 0)
    os.lseek(alias, 2, os.SEEK_SET)
    record("read at offset", lambda: os.pread(alias, 2, 5).hex())
    record("alias offset", lambda: os.read(fd, 2).hex())
    record("independent offset", lambda: os.read(other, 1).hex())
    record("read-only truncate", os.ftruncate, other, 1)
    record("read-only write", os.write, other, b"x")
    target = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 40)
    record("minimum slot", lambda: [target == 40, os.get_inheritable(target)])
    os.dup2(other, target)
    record("fixed replacement", lambda: [os.get_inheritable(target), os.read(target, 1).hex()])
    record("self duplicate", lambda: os.dup2(target, target) == target)
    os.close(target)
    record("closed slot", lambda: os.fstat(target).st_size)
    pid = os.fork()
    if pid == 0:
        os.close(alias)
        os._exit(int(os.read(fd, 2) != b"ef"))
    record("fork read", lambda: os.waitpid(pid, 0)[1])
    record("fork offset", os.lseek, alias, 0, os.SEEK_CUR)
    os.link("first", "second")
    os.symlink("first", "link")
    record("directory listing", lambda: sorted(os.listdir(work)))
    record("hard links", lambda: [os.stat("second").st_ino == os.fstat(fd).st_ino, os.fstat(fd).st_nlink])
    record("link type", stat.S_ISLNK, os.lstat("link").st_mode)
    record("readlink", os.readlink, "link", dir_fd=work)
    record("readlink on file", os.readlink, "second")
    record("no-follow", os.open, "link", os.O_RDONLY | os.O_NOFOLLOW)
    link = os.open("link", os.O_PATH | os.O_NOFOLLOW)
    record("empty path link", os.readlink, "", dir_fd=link)
    record("link handle read", lambda: os.read(link, 1).hex())
    os.close(link)
    record("access", lambda: [os.access("link", flag, dir_fd=work)
                             for flag in (os.F_OK, os.R_OK, os.W_OK, os.X_OK)])
    os.fchmod(alias, 0o700)
    record("mode through link", stat.S_IMODE, os.stat("link").st_mode)
    os.utime("link", ns=(1000000001, 2000000002))
    record("set timestamps", lambda: [os.fstat(fd).st_atime_ns, os.fstat(fd).st_mtime_ns])
    record("truncate by name", os.truncate, "link", 5)
    record("truncate by alias", os.ftruncate, alias, 10)
    record("truncate offset", os.lseek, fd, 0, os.SEEK_CUR)
    record("extension", lambda: os.pread(fd, 10, 0).hex())
    record("sync", os.fsync, alias)
    record("sync data", os.fdatasync, fd)
    record("advise", os.posix_fadvise, fd, 0, 5, os.POSIX_FADV_SEQUENTIAL)
    os.unlink("first")
    record("dangling link", lambda: os.stat("link").st_size)
    record("dangling access", os.access, "link", os.F_OK)
    os.unlink("second")
    record("unlinked contents", lambda: os.pread(other, 3, 0).hex())
    record("unlinked count", lambda: os.fstat(alias).st_nlink)
    for desc in (fd, alias, other):
        os.close(desc)
    os.unlink("link")
    os.rmdir(name, dir_fd=parent)
    record("removed cwd", os.getcwd)
    os.fchdir(parent)
    os.close(work)
    os.close(parent)
    print(json.dumps(results, sort_keys=True))


def collect(runtime=None, platform=None):
    script = inspect.getsource(exercise) + "\nexercise()\n"
    python = ["/usr/bin/python3", "-ISB", "-c", script]
    if not runtime:
        with tempfile.TemporaryDirectory(dir="/dev/shm") as tmpfs:
            return json.loads(subprocess.check_output(python, cwd=tmpfs, timeout=10))
    with tempfile.TemporaryDirectory(prefix="rb-vfs-compare-") as directory:
        base = Path(directory)
        bundle, config = fixture(base)
        config["process"].update(args=python, cwd="/tmp")
        (bundle / "config.json").write_text(json.dumps(config))
        state = base / "state"
        state.mkdir(mode=0o700)
        args = [runtime, "--rootless", "--network=none", "--ignore-cgroups", f"--root={state}"]
        if platform:
            args.append(f"--platform={platform}")
        args.extend(["run", "--bundle", str(bundle), "vfs-probe"])
        return json.loads(subprocess.check_output(args, stdin=subprocess.DEVNULL, timeout=30))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", default="./runb")
    parser.add_argument("--runsc", default="runsc")
    parser.add_argument("--platform", choices=["systrap", "ptrace", "notify"])
    parser.add_argument("--strict", action="store_true", help="require runb to match Linux")
    args = parser.parse_args()
    linux = collect()
    runb = collect(args.runtime, args.platform)
    runsc = collect(args.runsc)
    assert linux.keys() == runb.keys() == runsc.keys()
    for name in linux:
        if linux[name] != runb[name] or linux[name] != runsc[name]:
            print(f"{name}: Linux {linux[name]!r}, runb {runb[name]!r}, runsc {runsc[name]!r}")
    for label, actual in [("runb", runb), ("runsc", runsc)]:
        count = sum(linux[name] == actual[name] for name in linux)
        print(f"{label} matches Linux on {count}/{len(linux)} observations")
    if args.strict and linux != runb:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
