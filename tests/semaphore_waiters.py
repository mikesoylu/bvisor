"""Exercise semaphore waiters inside an isolated guest IPC namespace."""

import ctypes as c
import errno
import os
import signal
import statistics
import struct
import sys
import time
import traceback


lib = c.CDLL(None, use_errno=True)
sem = lib.semget(0, 3, 0o600)
assert sem >= 0, c.get_errno()
GETPID, GETVAL, GETNCNT, GETZCNT, SETVAL, SETALL = 11, 12, 14, 15, 16, 17
UNDO = 4096


def control(index, cmd, arg=0):
    value = lib.semctl(sem, index, cmd, arg)
    assert value >= 0, (index, cmd, c.get_errno())
    return value


def operate(*changes, timeout=None, error=None):
    vector = b"".join(struct.pack("=HhH", *entry) for entry in changes)
    if timeout is None:
        rc = lib.semop(sem, vector, len(changes))
    else:
        stamp = struct.pack("=qq", *divmod(timeout, 1_000_000_000))
        rc = lib.semtimedop(sem, vector, len(changes), stamp)
    if error is None:
        assert rc == 0, (rc, c.get_errno())
    else:
        assert (rc, c.get_errno()) == (-1, error), (rc, c.get_errno(), error)


def child(action):
    pid = os.fork()
    if pid == 0:
        try:
            action()
        except BaseException:
            traceback.print_exc()
            os._exit(1)
        os._exit(0)
    return pid


def join(pid):
    status = os.waitpid(pid, 0)
    assert status == (pid, 0), status


def wait_for(index, cmd, expected):
    limit = time.monotonic() + 3
    while control(index, cmd) != expected:
        assert time.monotonic() < limit, (index, cmd, expected)
        time.sleep(.001)


def measure():
    samples = []
    for _ in range(5):
        start = time.perf_counter_ns()
        for _ in range(256):
            os.uname()
        samples.append((time.perf_counter_ns() - start) / 256)
    return round(statistics.median(samples))


def queued(count, timing):
    # No operation on the wait set occurs during the two samples.
    if timing:
        print("uname, no waiters (ns)", measure())
    children = [child(lambda: operate((0, -1, 0), (1, 1, UNDO))) for _ in range(count)]
    wait_for(0, GETNCNT, count)
    if timing:
        print(f"uname, {count} waiters (ns)", measure())
    else:
        for _ in range(32):
            os.uname()
    assert control(0, GETNCNT) == count and control(1, GETVAL) == 0
    control(0, SETVAL, count)
    for pid in children:
        join(pid)
    assert control(0, GETNCNT) == 0
    assert control(0, GETVAL) == control(1, GETVAL) == 0


def cancellation():
    def interruptible():
        signal.signal(signal.SIGUSR1, lambda *_: None)
        operate((1, 3, UNDO), (0, -1, 0), timeout=2_000_000_000, error=errno.EINTR)

    pid = child(interruptible)
    wait_for(0, GETNCNT, 1)
    os.kill(pid, signal.SIGUSR1)
    join(pid)
    assert control(0, GETNCNT) == 0 and control(1, GETVAL) == 0

    # A shorter deadline joins behind an existing waiter. The timeout
    # must leave the predecessor intact and roll back its own prefix.
    long = child(lambda: operate((0, -1, 0), timeout=3_000_000_000))
    wait_for(0, GETNCNT, 1)
    short = child(lambda: operate((1, 1, UNDO), (0, -1, 0),
                                  timeout=40_000_000, error=errno.EAGAIN))
    join(short)
    assert control(0, GETNCNT) == 1 and control(1, GETVAL) == 0
    control(0, SETVAL, 1)
    join(long)
    assert control(0, GETVAL) == 0 and control(0, GETNCNT) == 0


def ordered():
    reader, writer = os.pipe()

    def wait(index):
        operate((0, -1, 0), timeout=3_000_000_000)
        assert os.write(writer, bytes([index])) == 1

    children = []
    for index in range(6):
        children.append(child(lambda: wait(index)))
        wait_for(0, GETNCNT, len(children))
    os.close(writer)
    for index, pid in enumerate(children):
        # Changing a different index forces an unsuccessful retry.
        # Rotate the pending requests without changing admission order.
        control(1, SETVAL, index)
        control(0, SETVAL, 1)
        assert os.read(reader, 1) == bytes([index])
        join(pid)
    os.close(reader)
    control(1, SETVAL, 0)

    # The later batch changes an index needed by the earlier one.
    # Both must complete after a single SETVAL without another event.
    first = child(lambda: operate((0, -1, 0), timeout=3_000_000_000))
    wait_for(0, GETNCNT, 1)
    second = child(lambda: operate((1, -1, 0), (0, 1, 0), timeout=3_000_000_000))
    wait_for(1, GETNCNT, 1)
    control(1, SETVAL, 1)
    join(first)
    join(second)
    assert control(0, GETVAL) == control(1, GETVAL) == 0


def adjustments(clear_all):
    control(0, SETALL, struct.pack("=3H", 1, 4, 2))
    read_end, writer = os.pipe()

    def held():
        os.close(writer)
        operate((0, -1, UNDO), (1, 1, UNDO), (2, 1, UNDO))
        assert os.read(read_end, 1) == b"x"

    owner = child(held)
    os.close(read_end)
    wait_for(0, GETVAL, 0)
    if clear_all:
        control(0, SETALL, struct.pack("=3H", 5, 6, 7))
    else:
        # Changing just index 1 leaves both other adjustments in place.
        # Only the owner's exit can wake the waiting process.
        control(1, SETVAL, 9)
        waiter = child(lambda: operate((0, -1, 0), timeout=3_000_000_000))
        wait_for(0, GETNCNT, 1)
    os.write(writer, b"x")
    os.close(writer)
    join(owner)
    if not clear_all:
        join(waiter)
        assert control(2, GETPID) == owner
    actual = [control(index, GETVAL) for index in range(3)]
    assert actual == ([5, 6, 7] if clear_all else [0, 9, 2]), actual


try:
    timing = "--timing" in sys.argv
    queued(24 if timing else 8, timing)
    cancellation()
    ordered()
    adjustments(False)
    adjustments(True)
    positive = child(lambda: operate((0, 0, 0), error=errno.EIDRM))
    negative = child(lambda: operate((1, -7, 0), error=errno.EIDRM))
    wait_for(0, GETZCNT, 1)
    wait_for(1, GETNCNT, 1)
    control(0, 0)
    sem = -1
    join(positive)
    join(negative)
    print("semaphore waiter checks passed")
finally:
    if sem >= 0:
        lib.semctl(sem, 0, 0)
