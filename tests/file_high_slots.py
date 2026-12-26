"""A regular file can share the virtual descriptor range without becoming virtual."""
import ctypes
import errno
import fcntl
import os
import resource
import tempfile

lib = ctypes.CDLL(None, use_errno=True)
limit = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
lock = fcntl.LOCK_EX | fcntl.LOCK_NB


def probe(name, busy):
    fd = os.open(name, os.O_RDWR)
    try:
        fcntl.flock(fd, lock)
    except OSError as exc:
        assert busy and exc.errno == errno.EAGAIN, (busy, exc.errno)
    else:
        assert not busy
    finally:
        os.close(fd)


with tempfile.TemporaryDirectory(dir="/tmp") as root:
    name = root + "/lock"
    with open(name, "wb") as out:
        out.write(b"abcdef")
    if limit > 1025:
        # Both endpoints can be above the dispatch range. The alias
        # must survive replacement of its original slot and a failed
        # dup3, retaining its own per-slot close-on-exec bit.
        fd = os.open(name, os.O_RDONLY)
        for old, new in [(1024, 1025), (1025, 1024), (1024, 510)]:
            assert os.dup2(fd, old, inheritable=False) == old
            assert os.dup2(old, new) == new
            assert lib.syscall(292, old, new, 1) == -1 and ctypes.get_errno() == errno.EINVAL
            assert not os.get_inheritable(old) and os.get_inheritable(new)
            os.close(old)
            assert os.lseek(new, 1, 0) == 1 and os.read(fd, 1) == b"b"
            os.close(new)
        os.close(fd)
    for slot in (511, 512, 520, 1023, 1024, 4096):
        if slot >= limit:
            continue
        for how in ("close", "range", "replace", "detach"):
            fd = os.open(name, os.O_RDWR)
            fcntl.flock(fd, lock)
            assert os.dup2(fd, slot, inheritable=False) == slot
            assert not os.get_inheritable(slot)
            os.set_inheritable(slot, True)
            assert os.get_inheritable(slot) and not os.get_inheritable(fd)
            assert lib.syscall(436, slot, slot, 4) == 0
            assert not os.get_inheritable(slot)
            os.close(fd)
            # No-op setters still require a verified open slot. Both the
            # ioctl and fcntl paths must observe close_range above 511.
            for _ in range(4):
                for bit in (0, 1):
                    assert fcntl.fcntl(slot, fcntl.F_SETFD, bit) == 0
                    assert fcntl.ioctl(slot, 0x5450 | bit, 0) == 0
                    assert fcntl.fcntl(slot, fcntl.F_GETFD) == bit
            for n in range(12):
                assert os.fstat(slot).st_size == 6
                assert os.lseek(slot, n % 6, 0) == n % 6
                assert os.read(slot, 1) == b"abcdef"[n % 6:n % 6 + 1]
            probe(name, True)
            if how == "close":
                os.close(slot)
            elif how == "replace":
                reader, writer = os.pipe()
                os.dup2(writer, slot)
                os.close(writer)
                assert os.write(slot, b"x") == 1
                os.close(slot)
                assert os.read(reader, 1) == b"x"
                assert os.read(reader, 1) == b""
                os.close(reader)
            else:
                assert lib.syscall(436, slot, slot, 2 if how == "detach" else 0) == 0
            probe(name, False)

        fd = os.open(name, os.O_PATH)
        alias = fcntl.fcntl(fd, fcntl.F_DUPFD, slot)
        assert alias == slot
        os.close(fd)
        for _ in range(8):
            assert os.fstat(alias).st_size == 6
            assert fcntl.fcntl(alias, fcntl.F_GETFL) & os.O_PATH
            assert fcntl.fcntl(alias, fcntl.F_GETFD) == 0
            assert lib.syscall(16, alias, 0x5450, 0) == -1 and ctypes.get_errno() == errno.EBADF
        os.close(alias)

print("high file slots passed")
