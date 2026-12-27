"""Untimed readiness, alias identity, raw EINTR and poll output on interruption."""
import ctypes as c
import errno
import fcntl
import os
import resource
import signal
import time

lib = c.CDLL(None, use_errno=True)
timer = os.timerfd_create(time.CLOCK_MONOTONIC, flags=os.TFD_NONBLOCK)
empty = os.eventfd(0, os.EFD_NONBLOCK)
slot = 520 if resource.getrlimit(resource.RLIMIT_NOFILE)[0] >= 1024 else 31
alias = fcntl.fcntl(timer, fcntl.F_DUPFD_CLOEXEC, slot)
seen = []
signal.signal(signal.SIGALRM, lambda sig, frame: seen.append(sig))


def wait(nr, fd, success):
    sentinel = c.c_ulong(0x1234000011112222)
    if nr == 23:
        top = max(fd, alias, empty)
        bits = (c.c_ulong * (1 + top // 64))()
        for pos in (fd, alias, empty):
            bits[pos // 64] |= 1 << (pos % 64)
        original = bytes(bits)
        rc = lib.syscall(nr, top + 1, bits, None, None, None, sentinel)
        err = c.get_errno()
        if success:
            assert rc == 2, (nr, rc, err)
            assert int.from_bytes(bits, "little") == ((1 << fd) | (1 << alias)), list(bits)
        else:
            assert bytes(bits) == original
    else:
        entries = [fd, -1, alias, empty]
        fields = [(x & 0xffffffff) | (1 << 32) for x in entries]
        rows = (c.c_ulong * len(fields))(*(x | (0xbaad << 48) for x in fields))
        rc = lib.syscall(nr, rows, len(fields), -1 if nr == 7 else None, None, 8, sentinel)
        err = c.get_errno()
        assert [x & 0xffffffffffff for x in rows] == fields
        if success:
            assert rc == 2 and [x >> 48 for x in rows] == [1, 0, 1, 0], (nr, rc, err, list(rows))
        else:
            assert list(rows) == fields, (nr, rc, err, list(rows))
    if not success:
        assert rc == -1 and err == errno.EINTR, (nr, rc, err)


for nr in (7, 271, 23):
    for restart in (True, False):
        signal.siginterrupt(signal.SIGALRM, not restart)
        seen.clear()
        # The guard prevents an incorrectly restarted call from hanging.
        os.timerfd_settime_ns(timer, initial=2_000_000_000)
        signal.setitimer(signal.ITIMER_REAL, .06)
        wait(nr, timer, False)
        assert seen == [signal.SIGALRM], seen
        os.timerfd_settime_ns(timer, initial=50_000_000)
        wait(nr, timer, True)
        assert int.from_bytes(os.read(timer, 8), "little") == 1

# Replace the same alias with a pipe. Two registrations observe the
# same byte, without consuming it or retaining a writer across EOF.
for nr in (7, 271, 23):
    read, write = os.pipe()
    os.dup2(read, alias)
    child = os.fork()
    if not child:
        os.close(read)
        time.sleep(.08)
        os.write(write, b"A")
        os._exit(0)
    wait(nr, read, True)
    assert os.read(alias, 1) == b"A"
    assert os.waitpid(child, 0) == (child, 0)
    os.close(write)
    assert os.read(read, 1) == b""
    os.close(read)
