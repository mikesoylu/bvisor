"""Exercise the Linux/amd64 scheduling attribute ABI inside a guest."""
import ctypes as c
import errno
import os
import struct
import sys
import threading


lib = c.CDLL(None, use_errno=True)
lib.syscall.restype = c.c_long


def attrs(mode, nice, size=56, flags=0):
    return c.create_string_buffer(struct.pack("<IIQiIQQQII", size, mode, flags, nice, 0, 0, 0, 0, 0, 0), 80)


def call(nr, *args, error=0):
    c.set_errno(0)
    rc = lib.syscall(nr, *args)
    assert (rc, c.get_errno()) == (-int(bool(error)), error), (nr, rc, c.get_errno(), error)


def check(policy, nice, target=0):
    assert os.getpriority(os.PRIO_PROCESS, target) == nice
    assert os.sched_getscheduler(target) == policy
    for size in (48, 56, 80):
        out = c.create_string_buffer(b"\xff" * 80, 80)
        call(315, target, out, size, 0)
        n = min(size, 56)
        expected = attrs(policy, nice, n).raw[:n] + b"\xff" * (80 - n)
        assert out.raw == expected, (out.raw, expected)


def common():
    for mode, nice, size in [(3, 14, 0), (0, -8, 48), (3, -100, 56), (0, 123, 80)]:
        call(314, 0, attrs(mode, nice, size), 0)
        check(mode, max(-20, min(nice, 19)))
    call(314, threading.get_native_id(), attrs(5, 0), 0)
    check(5, 19, os.getpid())
    call(314, 0, None, 0, error=errno.EINVAL)
    call(314, -1, attrs(0, 1), 0, error=errno.EINVAL)
    call(314, 0, attrs(1, 1), 0, error=errno.EINVAL)
    call(314, 0, attrs(0, 1, flags=1), 0, error=errno.EINVAL)
    call(314, 0, attrs(0, 1), 1, error=errno.EINVAL)
    for size in (47, 80, 4097):
        bad = attrs(3, 5, size)
        bad[64] = 1
        call(314, 0, bad, 0, error=errno.E2BIG)
        assert struct.unpack_from("<I", bad)[0] == 56
    for offset in (20, 24, 32, 40, 48, 52):
        bad = attrs(0, 0)
        bad[offset] = 1
        call(314, 0, bad, 0, error=errno.EINVAL)
    for size in (47, 4097):
        call(315, 0, attrs(0, 0), size, 0, error=errno.EINVAL)
    check(5, 19)
    os.sched_setscheduler(0, os.SCHED_BATCH, os.sched_param(0))
    os.setpriority(os.PRIO_PROCESS, 0, 12)
    check(3, 12)
    if sys.argv[1:] != ["guest"]:
        return
    # Linux inherits both values. The tested runsc release resets
    # the policy to SCHED_OTHER in a new child.
    child = os.fork()
    if child == 0:
        check(3, 12)
        call(314, 0, attrs(0, -11), 0)
        check(0, -11)
        os._exit(0)
    assert os.waitpid(child, 0) == (child, 0)
    check(3, 12)


def explicit_thread():
    import concurrent.futures
    lib.pthread_self.restype = c.c_ulong
    priority = c.byref(c.c_int(0))
    leader = os.getpid()
    io = lib.syscall(252, 1, 0)
    initial = (os.getpriority(os.PRIO_PROCESS, 0), os.sched_getscheduler(0))

    def denied(peer):
        assert peer != threading.get_native_id()
        call(141, os.PRIO_PROCESS, peer, 19, error=errno.EPERM)
        call(251, 1, peer, 0x6000, error=errno.EPERM)
        call(142, peer, priority, error=errno.EPERM)
        call(144, peer, os.SCHED_BATCH, priority, error=errno.EPERM)

    def repeat(tid):
        for target in (tid, 0, c.c_ulong((1 << 32) | tid)):
            call(144, target, os.SCHED_BATCH, None, error=errno.EINVAL)
            call(144, target, os.SCHED_BATCH, 1, error=errno.EFAULT)
            call(144, target, os.SCHED_BATCH, c.byref(c.c_int(1)), error=errno.EINVAL)
            call(144, target, os.SCHED_BATCH, priority)
            call(141, os.PRIO_PROCESS, target, os.getpriority(0, 0))
            call(251, 1, target, 0x4007)
            assert lib.syscall(252, 1, target) == 0x4007
        call(251, 1, tid, 0x6000)
        assert lib.syscall(252, 1, 0) == 0x6000
        call(251, 1, tid, 0x4007)
        for which, who, level in [(2, tid, 0), (1, -1, 0), (1, tid, 0x4003), (1, tid, 0x2000)]:
            call(251, which, who, level, error=errno.EPERM)
        assert lib.syscall(252, 1, 0) == 0x4007

    def own():
        tid = threading.get_native_id()
        for target in (0, tid, c.c_ulong((1 << 32) | tid)):
            call(142, target, priority)
            call(142, target, None, error=errno.EINVAL)
            call(142, target, 1, error=errno.EFAULT)
            call(142, target, c.byref(c.c_int(1)), error=errno.EINVAL)
        call(141, os.PRIO_PGRP, 0, 19, error=errno.EPERM)
        call(141, os.PRIO_PROCESS, tid, -1, error=errno.EPERM)
        call(144, tid, os.SCHED_RR, priority, error=errno.EPERM)
        # libc spells the calling thread as a positive TID.
        me = c.c_ulong(lib.pthread_self())
        assert lib.pthread_setschedparam(me, os.SCHED_BATCH, priority) == 0
        assert lib.pthread_setschedprio(me, 0) == 0
        os.sched_setparam(tid, os.sched_param(0))
        os.setpriority(os.PRIO_PROCESS, tid, 19)
        repeat(tid)
        assert os.sched_getscheduler(tid) == os.SCHED_BATCH
        assert os.getpriority(os.PRIO_PROCESS, 0) == 19
        assert os.sched_getparam(tid).sched_priority == 0
        return tid

    def worker():
        denied(leader)
        tid = own()
        # The same selector operates on an existing advisory policy.
        call(314, tid, attrs(0, 6), 0)
        call(142, tid, priority)
        check(0, 6, tid)
        os.sched_setscheduler(tid, os.SCHED_BATCH, os.sched_param(0))
        os.setpriority(os.PRIO_PROCESS, tid, 14)
        repeat(tid)
        check(3, 14, 0)
        denied(leader)
        return tid

    with concurrent.futures.ThreadPoolExecutor(1) as pool:
        tid = pool.submit(worker).result()
        denied(tid)
        assert (os.getpriority(0, 0), os.sched_getscheduler(0)) == initial
        assert lib.syscall(252, 1, 0) == io
        assert own() == leader
        assert pool.submit(threading.get_native_id).result() == tid
        pool.submit(check, 3, 14, tid).result()


if __name__ == "__main__":
    if sys.argv[1:] == ["thread"]:
        explicit_thread()
    else:
        common()
