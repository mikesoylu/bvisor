"""Compare file and descriptor semantics in fresh tmpfs directories on Linux, runb and runsc."""
import argparse
import inspect
import json
from pathlib import Path
import statistics
import subprocess
import tempfile

from compare import fixture


def exercise():
    import ctypes as c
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
    anchor = os.open("work", os.O_PATH | os.O_DIRECTORY)
    os.fchdir(work)
    record("directory mode", stat.S_IMODE, os.fstat(work).st_mode)
    name = b"renamed-\xff (deleted)"
    os.rename("work", name, src_dir_fd=parent, dst_dir_fd=parent)
    record("cwd after rename", lambda: os.getcwdb() == root + b"/" + name)
    fd = os.open("first", os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o666, dir_fd=work)
    record("open mode", stat.S_IMODE, os.fstat(fd).st_mode)
    record("renamed directory anchor", lambda: os.stat("first", dir_fd=anchor).st_ino == os.fstat(fd).st_ino)
    def owner_query(target, op):
        if op in (16, 17):
            return fcntl.fcntl(target, op, b"x" * 8).hex()
        return fcntl.fcntl(target, op)

    def owners(label, target):
        for op in (9, 11, 16, 17, 1025):
            record(f"{label} owner query {op}", owner_query, target, op)

    owners("path", anchor)
    record("path-only seek", os.lseek, anchor, 0, os.SEEK_SET)
    record("path-only read", lambda: os.read(anchor, 1).hex())
    record("path-only flags", lambda: fcntl.fcntl(anchor, fcntl.F_GETFL) & (os.O_PATH | os.O_DIRECTORY))
    record("path-only mount", lambda: os.fstatvfs(anchor).f_bsize == os.fstatvfs(fd).f_bsize)
    anchor_copy = os.dup(anchor)
    same, created = 1027, 1028
    record("path description", fcntl.fcntl, anchor, same, anchor_copy)
    record("path creation query", fcntl.fcntl, anchor, created)
    os.dup2(parent, anchor)
    record("replaced description", fcntl.fcntl, anchor, same, anchor_copy)
    record("changed base", lambda: os.stat(name, dir_fd=anchor).st_ino == os.fstat(anchor_copy).st_ino)
    record("retained base", lambda: os.stat("first", dir_fd=anchor_copy).st_ino == os.fstat(fd).st_ino)
    os.close(anchor_copy)
    os.close(anchor)
    record("exclusive", os.open, "first", os.O_CREAT | os.O_EXCL | os.O_RDWR)
    record("directory only", os.open, "first", os.O_RDONLY | os.O_DIRECTORY)
    record("writev", os.writev, fd, [b"abcd", b"efgh"])
    alias = os.dup(fd)
    other = os.open("first", os.O_RDONLY)
    owners("file alias", alias)
    record("file self", fcntl.fcntl, fd, same, fd)
    record("file description", fcntl.fcntl, fd, same, alias)
    record("file independent description", fcntl.fcntl, fd, same, other)
    record("file missing peer", fcntl.fcntl, fd, same, -1)
    record("file creation", fcntl.fcntl, fd, created)
    record("file alias creation", fcntl.fcntl, alias, created)
    record("file reopened", fcntl.fcntl, other, created)
    record("dup cloexec", os.get_inheritable, alias)
    os.set_inheritable(alias, True)
    record("separate slot flags", lambda: [os.get_inheritable(x) for x in (fd, alias)])
    fcntl.fcntl(alias, fcntl.F_SETFL, os.O_APPEND)
    record("shared status flags", lambda: [bool(fcntl.fcntl(x, fcntl.F_GETFL) & os.O_APPEND)
                                         for x in (fd, alias, other)])
    fcntl.fcntl(fd, fcntl.F_SETFL, 0)
    os.lseek(alias, 2, os.SEEK_SET)
    import struct
    import termios

    def available(n):
        return struct.unpack("i", fcntl.ioctl(n, termios.FIONREAD, bytes(4)))[0]

    record("bad cwd file", os.fchdir, fd)
    record("bad cwd descriptor", os.fchdir, 123456)
    record("unchanged cwd", lambda: os.getcwdb() == root + b"/" + name)
    record("file bytes remaining", available, fd)
    lengths = (bytearray(1), bytearray(), bytearray(4))
    record("short sequential vector", os.readv, alias, lengths)
    record("short vector data", lambda: b"".join(lengths).hex())
    record("shared vector offset", os.lseek, fd, 0, os.SEEK_CUR)
    os.lseek(alias, 2, os.SEEK_SET)
    # Keep this separate so differing append support cannot affect later probes.
    stream = os.open("stream", os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
    shared = os.dup(stream)
    os.write(stream, b"abc")
    os.lseek(shared, 1, os.SEEK_SET)
    for flag in (os.RWF_HIPRI, os.RWF_DSYNC, os.RWF_SYNC):
        parts = bytearray(1), bytearray(2)
        record(f"vector read {flag}", os.preadv, shared, parts, 0, flag)
        record(f"vector data {flag}", lambda: b"".join(parts).hex())
        record(f"vector write {flag}", os.pwritev, shared, [b"a", b"bc"], 0, flag)
    fcntl.fcntl(shared, fcntl.F_SETFL, os.O_APPEND)
    record("positioned append", os.pwrite, stream, b"d", 0)
    record("vector append", os.pwritev, stream, [b"e", b"f"], 1, os.RWF_SYNC)
    record("append position", os.lseek, shared, 0, os.SEEK_CUR)
    record("sequential append", os.writev, shared, [b"g", b"h"])
    record("sequential append position", os.lseek, stream, 0, os.SEEK_CUR)
    record("appended bytes", lambda: os.pread(shared, 8, 0).hex())
    noappend = getattr(os, "RWF_NOAPPEND", 32)
    record("override append", os.pwritev, stream, [b"AB", b"C"], 0, noappend)
    record("override data", lambda: os.pread(shared, 12, 0).hex())
    record("override position", os.lseek, shared, 0, os.SEEK_CUR)
    record("override flags", lambda: fcntl.fcntl(shared, fcntl.F_GETFL) & os.O_APPEND)
    fcntl.fcntl(stream, fcntl.F_SETFL, 0)
    record("append once", os.pwritev, shared, [b"I", b"J"], -1, os.RWF_APPEND)
    record("append once data", lambda: os.pread(shared, 12, 0).hex())
    record("append once position", os.lseek, stream, 0, os.SEEK_CUR)
    record("append once flags", lambda: fcntl.fcntl(stream, fcntl.F_GETFL) & os.O_APPEND)
    record("append conflict", os.pwritev, stream, [b"x"], 0, noappend | os.RWF_APPEND)
    os.close(shared)
    os.close(stream)
    os.unlink("stream")

    # Compare conflicts across open descriptions and aliases.
    def lock(n, change, kind):
        key = struct.pack("=hh4xqqi4x", kind, 0, 1, 2, 0)
        reply = fcntl.fcntl(n, fcntl.F_OFD_SETLK if change else fcntl.F_OFD_GETLK, key)
        return list(struct.unpack("=hh4xqqi4x", reply))

    def process_query(n):
        query = struct.pack("=hh4xqqi4x", fcntl.F_WRLCK, 0, 1, 2, 1234)
        answer = fcntl.fcntl(n, fcntl.F_GETLK, query)
        return list(struct.unpack("=hh4xqqi4x", answer))

    record("OFD lock", lock, fd, True, fcntl.F_WRLCK)
    record("POSIX vs same OFD", process_query, fd)
    record("POSIX vs other OFD", process_query, other)
    record("OFD conflict", lock, other, False, fcntl.F_RDLCK)
    record("OFD alias", lock, alias, False, fcntl.F_WRLCK)
    record("OFD unlock", lock, alias, True, fcntl.F_UNLCK)
    record("OFD after unlock", lock, other, False, fcntl.F_WRLCK)
    record("POSIX after unlock", process_query, alias)
    record("POSIX lock", fcntl.lockf, alias, fcntl.LOCK_EX | fcntl.LOCK_NB)
    record("POSIX own process", process_query, other)
    record("POSIX unlock", fcntl.lockf, alias, fcntl.LOCK_UN)

    reader, writer = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
    clone = os.dup(reader)
    owners("pipe", clone)
    record("pipe description", fcntl.fcntl, reader, same, clone)
    record("opposite pipe description", fcntl.fcntl, reader, same, writer)
    record("pipe capacity", lambda: fcntl.fcntl(reader, fcntl.F_GETPIPE_SZ) ==
           fcntl.fcntl(writer, fcntl.F_GETPIPE_SZ) > 0)
    record("pipe flags", lambda: [os.get_inheritable(reader), os.get_blocking(writer)])
    record("pipe empty", lambda: os.read(clone, 8).hex())
    record("pipe writev", os.writev, writer, [b"pipe", b"bytes"])
    record("pipe bytes queued", available, reader)
    record("pipe advice", os.posix_fadvise, reader, 0, 1, os.POSIX_FADV_WILLNEED)
    record("write pipe advice", os.posix_fadvise, writer, 0, 1, os.POSIX_FADV_DONTNEED)
    record("directory advice", os.posix_fadvise, work, 0, 0, os.POSIX_FADV_NORMAL)
    record("read-only advice", os.posix_fadvise, other, 0, 1, os.POSIX_FADV_RANDOM)
    record("pipe partial read", lambda: os.read(clone, 3).hex())
    record("pipe bytes remaining", available, writer)
    record("pipe nonblocking ioctl", lambda: fcntl.ioctl(reader, termios.FIONBIO, bytes(4)).hex())
    record("pipe shared mode", os.get_blocking, clone)
    os.close(writer)
    record("pipe drain", lambda: os.read(reader, 8).hex())
    record("pipe EOF", lambda: os.read(clone, 1).hex())
    os.close(clone)
    os.close(reader)
    libc = c.CDLL(None, use_errno=True)

    def tee(rd, wr, length):
        copied = libc.tee(rd, wr, length, os.SPLICE_F_NONBLOCK)
        if copied < 0:
            raise OSError(c.get_errno(), "tee")
        return copied

    a, b = os.pipe2(os.O_NONBLOCK)
    x, y = os.pipe2(os.O_NONBLOCK)
    record("tee empty", tee, a, y, 8)
    record("splice empty", os.splice, a, y, 8, flags=os.SPLICE_F_NONBLOCK)
    os.write(b, b"original")
    record("tee partial", tee, a, y, 3)
    record("tee copy", lambda: os.read(x, 8).hex())
    record("tee source", available, a)
    record("splice partial", os.splice, a, y, 4, flags=os.SPLICE_F_NONBLOCK)
    record("splice data", lambda: os.read(x, 8).hex())
    record("splice remainder", lambda: os.read(a, 8).hex())
    os.close(b)
    record("tee EOF", tee, a, y, 8)
    record("splice EOF", os.splice, a, y, 8, flags=os.SPLICE_F_NONBLOCK)
    for slot in (a, x, y):
        os.close(slot)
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

    def entries(nr, slot, size):
        buffer = c.create_string_buffer(size)
        length = libc.syscall(nr, slot, buffer, size)
        if length < 0:
            raise OSError(c.get_errno(), "getdents")
        data = buffer.raw[:length]
        result = []
        offset = 0
        while offset < length:
            end = offset + int.from_bytes(data[offset + 16:offset + 18], "little")
            if not offset + 24 <= end <= length or end % 8:
                return "invalid record"
            if nr == 78:
                name, kind = data[offset + 18:end - 1], data[end - 1]
            else:
                name, kind = data[offset + 19:end], data[offset + 18]
            if b"\0" not in name:
                return "unterminated name"
            result.append([name.split(b"\0", 1)[0].hex(), kind])
            offset = end
        return sorted(result)

    twin = os.dup(work)
    for nr in (78, 217):
        os.lseek(work, 0, 0)
        record(f"small listing {nr}", entries, nr, twin, 23)
        record(f"directory records {nr}", entries, nr, work, 4096)
        record(f"directory alias EOF {nr}", entries, 217 if nr == 78 else 78, twin, 4096)
    record("directory fsync", os.fsync, twin)
    record("directory fdatasync", os.fdatasync, twin)
    os.close(twin)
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
    path = os.open("first", os.O_PATH)
    path_copy = os.dup(path)
    record("path-only file flags", lambda: fcntl.fcntl(path, fcntl.F_GETFL) & os.O_PATH)
    record("path-only file alias", lambda: os.fstat(path_copy).st_ino == os.fstat(fd).st_ino)
    record("path-only file pread", lambda: os.pread(path_copy, 1, 0).hex())
    record("path-only file write", os.write, path_copy, b"x")
    record("path-only file chmod", os.fchmod, path_copy, 0o600)
    # The cwd itself contains non-UTF8 bytes and ends in ' (deleted)'.
    key = "user.test"
    record("directory attribute", os.setxattr, ".", key, b"cwd")
    record("directory attribute by fd", lambda: os.getxattr(work, key).hex())
    record("directory attribute removal", os.removexattr, work, key)
    record("file attribute", os.setxattr, fd, key, bytes([1, 0, 255]), os.XATTR_CREATE)
    record("attribute by name", lambda: os.getxattr("second", key).hex())
    record("attribute through link", lambda: os.getxattr("link", key).hex())
    record("attribute no-follow", lambda: os.getxattr("link", key, follow_symlinks=False).hex())
    record("attribute by path handle", lambda: os.getxattr(path, key).hex())
    record("attribute list", lambda: key in os.listxattr(alias))
    record("duplicate attribute", os.setxattr, alias, key, b"again", os.XATTR_CREATE)
    record("replace attribute", os.setxattr, "second", key, b"new", os.XATTR_REPLACE)
    os.unlink("first")
    record("dangling link", lambda: os.stat("link").st_size)
    record("dangling access", os.access, "link", os.F_OK)
    os.unlink("second")
    record("unlinked contents", lambda: os.pread(other, 3, 0).hex())
    record("unlinked count", lambda: os.fstat(alias).st_nlink)
    record("unlinked attribute", lambda: os.getxattr(other, key).hex())
    record("unlinked removal", os.removexattr, alias, key)
    record("attribute removed", lambda: os.getxattr(fd, key).hex())
    record("unlinked path alias", lambda: [os.fstat(path_copy).st_nlink, os.fstat(path).st_size])
    os.dup2(fd, path)
    record("replaced path access", lambda: os.pread(path, 3, 0).hex())
    record("old path access", lambda: os.pread(path_copy, 3, 0).hex())
    for desc in (fd, alias, other, path, path_copy):
        os.close(desc)
    os.unlink("link")
    os.rmdir(name, dir_fd=parent)
    record("removed cwd", os.getcwd)
    os.fchdir(parent)
    os.close(work)
    os.close(parent)
    # File seals are inode properties. Descriptor flags apply per
    # slot, while aliases share the position and the open status.
    mem = os.memfd_create("vfs", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    duplicate = fcntl.fcntl(mem, fcntl.F_DUPFD, 60)
    record("memory file description", fcntl.fcntl, mem, same, duplicate)
    record("memory file slots", lambda: [os.get_inheritable(x) for x in (mem, duplicate)])
    record("memory file owner", lambda: os.fstat(mem).st_uid == os.geteuid())
    record("memory file write", os.write, duplicate, b"payload")
    record("memory file offset", os.lseek, mem, 0, os.SEEK_CUR)
    record("memory file seal", fcntl.fcntl, mem, fcntl.F_ADD_SEALS, fcntl.F_SEAL_GROW)
    record("memory file shared seal", fcntl.fcntl, duplicate, fcntl.F_GET_SEALS)
    record("memory file refused extension", os.ftruncate, duplicate, 20)
    os.close(mem)
    record("memory file write seal", fcntl.fcntl, duplicate, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE)
    record("memory file refused write", os.pwrite, duplicate, b"x", 1)
    record("memory file readback", lambda: os.pread(duplicate, 7, 0).hex())
    record("memory file final seal", fcntl.fcntl, duplicate, fcntl.F_ADD_SEALS, fcntl.F_SEAL_SEAL)
    record("memory file repeated seal", fcntl.fcntl, duplicate, fcntl.F_ADD_SEALS, fcntl.F_SEAL_SEAL)

    def readiness(nr, *items):
        rows = (c.c_uint64 * len(items))(*((fd & 0xffffffff) | (mask << 32) | (42 << 48)
                                            for fd, mask in items))
        timeout = (c.c_long * 2)()
        rc = libc.syscall(nr, rows, len(rows), timeout if nr == 271 else 0, 0, 8)
        if rc < 0:
            raise OSError(c.get_errno(), "poll")
        return [rc, [row >> 48 for row in rows]]

    def snapshot(label, *items):
        for nr in (7, 271):
            record(f"poll {nr} {label}", readiness, nr, *items)

    def sets(nr, *slots):
        # Return the count and each of the three result bits in slot
        # order, independently of the descriptor numbers in this guest.
        n = max(slots) + 1
        fields = [(c.c_ulong * ((n + 63) // 64))() for _ in range(3)]
        for field in fields:
            for fd in slots:
                field[fd // 64] |= 1 << (fd % 64)
        zero = (c.c_long * 2)()
        pair = (c.c_ulong * 2)(0, 8)
        rc = libc.syscall(nr, n, *fields, zero, pair)
        if rc < 0:
            raise OSError(c.get_errno(), "select")
        return [rc, [[(field[fd // 64] >> (fd % 64)) & 1 for fd in slots] for field in fields]]

    def select_snapshot(label, *slots):
        for nr in (23, 270):
            record(f"select {nr} {label}", sets, nr, *slots)

    select_snapshot("memory", duplicate)
    snapshot("memory", (duplicate, 0xffff), (duplicate, 0), (duplicate, 1))
    os.close(duplicate)
    snapshot("missing", (-1, 0xffff), (duplicate, 0))
    select_snapshot("missing", duplicate)
    rd, wr = os.pipe()
    snapshot("empty pipe", (rd, 1), (wr, 4))
    select_snapshot("empty pipe", rd, wr)
    os.write(wr, b"x")
    os.close(wr)
    snapshot("hangup", (rd, 1), (rd, 0))
    select_snapshot("hangup", rd)
    os.close(rd)

    # The slot number must not change the semantics of a file, pipe or
    # counter. Restore the original streams even when an operation fails.
    original = [os.dup(slot) for slot in range(3)]
    output = os.memfd_create("redirect")
    try:
        for slot in range(3):
            os.dup2(output, slot)
        record("redirect write", os.write, 1, b"ab")
        record("redirect vector", os.writev, 2, [b"cd", b"ef"])
        record("redirect position", os.lseek, 0, 0, os.SEEK_CUR)
        os.lseek(output, 0, os.SEEK_SET)
        record("redirect read", lambda: os.read(0, 6).hex())
        record("redirect EOF", lambda: os.read(0, 1).hex())
    finally:
        for slot, saved in enumerate(original):
            os.dup2(saved, slot)
            os.close(saved)
        os.close(output)

    def counter_value(fd):
        before = bytearray(3)
        after = bytearray(b"z" * 7)
        amount = os.readv(fd, [before, after])
        return [amount, int.from_bytes(before + after[:5], "little"), after[5:].hex()]

    import select
    import time
    for name, flags in (("sum", 0), ("semaphore", os.EFD_SEMAPHORE)):
        event = os.eventfd(2, os.EFD_NONBLOCK | flags)
        twin = fcntl.fcntl(event, fcntl.F_DUPFD_CLOEXEC, 70)
        snapshot(name, (event, 1), (twin, 5), (twin, 0))
        record(name + " short read", lambda: os.read(event, 4).hex())
        record(name + " scatter", counter_value, twin)
        record(name + " remaining", os.eventfd_read, event)
        record(name + " drained", os.eventfd_read, twin)
        record(name + " blocking flag", os.get_blocking, event)
        os.close(twin)
        os.close(event)
    timer = os.timerfd_create(time.CLOCK_MONOTONIC, flags=os.TFD_NONBLOCK)
    twin = os.dup(timer)
    record("timer empty", counter_value, timer)
    os.timerfd_settime_ns(twin, initial=1_000_000)
    poller = select.poll()
    poller.register(timer, select.POLLIN)
    record("timer ready", lambda: bool(poller.poll(2000)))
    snapshot("expired timer", (timer, 1), (twin, 4))
    record("timer short read", lambda: os.read(twin, 7).hex())
    record("timer scatter", counter_value, timer)
    record("timer drained", counter_value, twin)
    record("timer disarm", os.timerfd_settime_ns, timer)
    os.close(twin)
    os.close(timer)
    source = os.open("range-in", os.O_CREAT | os.O_RDWR, 0o600)
    dest = os.open("range-out", os.O_CREAT | os.O_RDWR, 0o600)
    os.write(source, b"abcdefgh")
    os.lseek(source, 1, 0)
    record("bounded range copy", os.copy_file_range, source, dest, 3)
    record("explicit range copy", os.copy_file_range, source, dest, 9, 6, 5)
    record("copy file positions", lambda: [os.lseek(n, 0, 1) for n in (source, dest)])
    record("range data", lambda: os.pread(dest, 8, 0).hex())
    record("range EOF", os.copy_file_range, source, dest, 1, 8, 0)
    record("overlapping range error", os.copy_file_range, source, source, 3, 0, 1)
    os.lseek(source, 1, 0)
    os.lseek(dest, 0, 0)
    record("sendfile cursor", os.sendfile, dest, source, None, 4)
    record("sendfile explicit", os.sendfile, dest, source, 6, 5)
    record("sendfile positions", lambda: [os.lseek(n, 0, 1) for n in (source, dest)])
    record("sendfile data", lambda: os.pread(dest, 6, 0).hex())
    record("sendfile EOF", os.sendfile, dest, source, 8, 3)
    record("disjoint in-place copy", os.copy_file_range, dest, dest, 3, 0, 16)
    record("in-place data", lambda: os.pread(dest, 3, 16).hex())
    record("in-place offset", os.lseek, dest, 0, 1)
    os.close(source)
    os.close(dest)

    import mmap

    def msync(address, length, flags):
        if libc.msync(c.c_void_p(address), c.c_size_t(length), flags):
            raise OSError(c.get_errno(), "msync")
        return 0

    def unlock(address, length):
        if libc.munlock(c.c_void_p(address), c.c_size_t(length)):
            raise OSError(c.get_errno(), "munlock")
        return 0

    def residency(address, length):
        out = (c.c_ubyte * 3)(7, 7, 7)
        if libc.mincore(c.c_void_p(address), c.c_size_t(length), out):
            raise OSError(c.get_errno(), "mincore")
        return list(out)

    fd = os.open("sync", os.O_RDWR | os.O_CREAT, 0o600)
    os.ftruncate(fd, 8192)
    with mmap.mmap(fd, 8192) as shared, mmap.mmap(fd, 8192, flags=mmap.MAP_PRIVATE) as private:
        os.unlink("sync")
        os.close(fd)
        shared[:4] = b"data"
        private[:4] = b"copy"
        first = c.addressof(c.c_char.from_buffer(shared))
        second = c.addressof(c.c_char.from_buffer(private))
        record("shared memory sync", msync, first, 4097, 4)
        record("private memory sync", msync, second, 8192, 4)
        record("async memory sync", msync, second, 8192, 1)
        record("empty memory sync", msync, second, 0, 4)
        record("unaligned memory sync", msync, first + 1, 1, 4)
        record("conflicting memory sync flags", msync, first, 1, 5)
        private[4096] = 42
        record("residency of touched pages", residency, second, 4097)
        record("residency empty", residency, 0, 0)
        record("residency inaccessible", residency, 0, 1)
        record("residency alignment", residency, first + 1, 1)
        record("unlock misaligned pages", unlock, second + 4094, 4)
        record("unlock empty", unlock, 0, 0)
        record("unlock hole", unlock, 0, 4096)
        record("unlock all", libc.munlockall)
        record("independent mappings", lambda: shared[:4] == b"data" and private[:4] == b"copy")
    print(json.dumps(results, sort_keys=True))


def virtual_view():
    """Compare observations that intentionally hide backing details."""
    import ctypes as c
    import json
    import mmap
    import os

    results = {}
    libc = c.CDLL(None, use_errno=True)
    fd = os.open(".", os.O_PATH)
    for path in ("/", ".", "/dev", "/proc", "/proc/self", "/proc/thread-self/exe", "/proc/self/fd/" + str(fd), fd):
        out = (c.c_ulong * 15)()
        if isinstance(path, int):
            name = "directory descriptor"
            ret = libc.fstatfs(path, out)
        else:
            name = "/proc/self/fd/N" if path.startswith("/proc/self/fd/") else path
            ret = libc.statfs(os.fsencode(path), out)
        results["filesystem ID " + name] = ("hidden" if not out[7] else "visible") if not ret else c.get_errno()
    os.close(fd)

    page = mmap.PAGESIZE
    with mmap.mmap(-1, 3 * page, flags=mmap.MAP_PRIVATE) as area:
        base = c.addressof(c.c_char.from_buffer(area))

        def observe(label):
            vec = (c.c_ubyte * 3)(7, 7, 7)
            c.set_errno(0)
            ret = libc.mincore(c.c_void_p(base), c.c_size_t(3 * page), vec)
            results[label] = [ret, c.get_errno(), list(vec)]

        observe("untouched pages")
        assert libc.mprotect(c.c_void_p(base + page), page, 0) == 0
        observe("protected middle page")
        assert libc.munmap(c.c_void_p(base + page), page) == 0
        observe("missing middle page")
    print(json.dumps(results, sort_keys=True))


def poll_cost():
    """Measure ready and idle polls inside one running workload."""
    import ctypes as c
    import json
    import os
    import select
    import socket
    import time

    samples = {}

    def measure(name, slots, readable, timeout=0):
        watch = select.poll()
        for fd in slots:
            watch.register(fd, select.POLLIN)
        expected = [(fd, select.POLLIN) for fd in readable]
        assert watch.poll(timeout) == expected
        values = []
        for _ in range(8):
            start = time.monotonic_ns()
            for _ in range(384):
                watch.poll(timeout)
            values.append((time.monotonic_ns() - start) / 384_000)
        assert watch.poll(timeout) == expected
        samples[name] = values[1:]

    file = os.memfd_create("ready")
    counter = os.eventfd(1)
    reader, writer = os.pipe()
    measure("Ready file", [file], [file])
    measure("Ready eventfd", [counter], [counter])
    measure("Idle pipe", [reader, writer], [])
    measure("Timed file", [file], [file], 1500)
    measure("Timed eventfd", [counter], [counter], 1500)
    tx, rx = socket.socketpair()
    with tx, rx:
        tx.sendall(b"x")
        measure("Timed Unix pair", [rx.fileno(), reader], [rx.fileno()], 1500)
        assert rx.recv(1) == b"x"
    # Use the raw ABI for ppoll so the array, timeout and null signal
    # mask are identical for every sample.
    libc = c.CDLL(None)
    row = c.c_uint64(counter | (select.POLLIN << 32))
    zero = (c.c_long * 2)()
    args = (271, c.byref(row), 1, zero, 0, 8)
    values = []
    for _ in range(8):
        start = time.monotonic_ns()
        for _ in range(384):
            rc = libc.syscall(*args)
        values.append((time.monotonic_ns() - start) / 384_000)
        assert rc == 1 and row.value >> 48 == select.POLLIN
    samples["eventfd ppoll"] = values[1:]
    for name, descriptors, expected in (
        ("Ready epoll", [counter], [(counter, select.EPOLLIN)]),
        ("Idle pipe epoll", [reader, writer], []),
        ("Mixed epoll", [counter, reader, writer], [(counter, select.EPOLLIN)]),
    ):
        with select.epoll() as group:
            for descriptor in descriptors:
                group.register(descriptor, select.EPOLLIN)
            values = []
            for _ in range(8):
                start = time.monotonic_ns()
                for _ in range(384):
                    result = group.poll(0, len(descriptors))
                values.append((time.monotonic_ns() - start) / 384_000)
                assert result == expected
            samples[name] = values[1:]
    for label, fds, ready in (("Ready file select", [file], [file]),
                              ("Idle pipe select", [reader, writer], [])):
        values = []
        for _ in range(8):
            start = time.monotonic_ns()
            for _ in range(384):
                result = select.select(fds, [], [], 0)
            values.append((time.monotonic_ns() - start) / 384_000)
            assert result == (ready, [], [])
        samples[label] = values[1:]
    with socket.socket(type=socket.SOCK_DGRAM) as a, socket.socket(type=socket.SOCK_DGRAM) as b:
        measure("Idle UDP pair", [a, b], [])
        measure("UDP and file", [a, file], [file])
    for fd in (reader, writer, counter, file):
        os.close(fd)
    print(json.dumps(samples))


def collect(runtime=None, platform=None, probe=exercise, nofile=None):
    script = inspect.getsource(probe) + f"\n{probe.__name__}()\n"
    python = ["/usr/bin/python3", "-ISB", "-c", script]
    if not runtime:
        with tempfile.TemporaryDirectory(dir="/dev/shm") as tmpfs:
            return json.loads(subprocess.check_output(python, cwd=tmpfs, timeout=10))
    with tempfile.TemporaryDirectory(prefix="rb-vfs-compare-") as directory:
        base = Path(directory)
        bundle, config = fixture(base)
        config["process"].update(args=python, cwd="/tmp")
        if nofile is not None:
            config["process"]["rlimits"] = [dict(type="RLIMIT_NOFILE", soft=nofile, hard=1024)]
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
    parser.add_argument("--strict", action="store_true", help="fail on differences with the selected reference")
    parser.add_argument("--virtual", action="store_true", help="compare virtual filesystem IDs and page residency with runsc")
    parser.add_argument("--poll-cost", action="store_true", help="time immediate poll, ppoll, epoll and select results inside each guest")
    parser.add_argument("--nofile", type=int, choices=(128, 512, 1024), help="soft guest descriptor limit for --poll-cost")
    args = parser.parse_args()
    if args.nofile is not None and not args.poll_cost:
        parser.error("--nofile requires --poll-cost")
    if args.poll_cost:
        if args.virtual or args.strict:
            parser.error("--poll-cost measures time only and cannot be combined with --virtual or --strict")
        linux = collect(probe=poll_cost)
        runb = collect(args.runtime, args.platform, poll_cost, args.nofile)
        runsc = collect(args.runsc, probe=poll_cost, nofile=args.nofile)
        assert linux.keys() == runb.keys() == runsc.keys()
        print("Median µs per immediate result across seven batches of 384 calls")
        print(f"{'Workload':18} {'Linux':>9} {'runb':>9} {'runsc':>9}")
        for name in linux:
            values = (statistics.median(view[name]) for view in (linux, runb, runsc))
            print(f"{name:18} " + " ".join(f"{value:9.2f}" for value in values))
        return
    if args.virtual:
        runb = collect(args.runtime, args.platform, virtual_view)
        runsc = collect(args.runsc, probe=virtual_view)
        assert runb.keys() == runsc.keys()
        count = 0
        for name, value in runsc.items():
            if runb[name] == value:
                count += 1
            else:
                print(f"{name}: runb {runb[name]!r}, runsc {value!r}")
        print(f"runb matches runsc on {count}/{len(runsc)} virtual filesystem observations")
        if args.strict and runb != runsc:
            raise SystemExit(1)
        return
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
