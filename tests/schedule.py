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


if __name__ == "__main__":
    common()
