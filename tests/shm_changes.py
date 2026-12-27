"""Control private System V segments. Also runs unmodified on Linux."""
import ctypes as c
import errno
import os
import signal
import struct
import sys

lib = c.CDLL(None, use_errno=True)
lib.syscall.restype = c.c_long
flags = set(sys.argv[1:])
committed = 0


def control(segment, cmd, buf=None, expected=0):
    global committed
    c.set_errno(0)
    rc = lib.syscall(31, c.c_long(segment), c.c_long(cmd), buf)
    error = c.get_errno()
    assert (rc, error) == (-int(bool(expected)), expected), (segment, cmd, rc, error, expected)
    if not expected and cmd & 0xffffffff in (0, 1):
        committed += 1


def create():
    segment = lib.shmget(0, 4096, 0o600)
    assert segment >= 0, c.get_errno()
    return segment


def status(segment, mode):
    record = c.create_string_buffer(112)
    control(segment, 2, record)
    assert struct.unpack_from("=II", record, 4) == (os.geteuid(), os.getegid())
    assert struct.unpack_from("=I", record, 20)[0] & 0o777 == mode
    return record


segment = create()
try:
    data = status(segment, 0o600)
    struct.pack_into("=I", data, 20, 0o640)
    control(segment, 1, None, errno.EFAULT)
    control(segment, 1, c.c_void_p(-1), errno.EFAULT)
    control(-1, 1, data, errno.EINVAL)
    control(-1, 0, None, errno.EINVAL)
    if "filtered" in flags:
        for cmd in (0, 1):
            control(segment, 0x100000000 | cmd, data, errno.EBUSY)
        status(segment, 0o600)
    control(0x100000000 | segment, 0x200000001, data)
    data = status(segment, 0o640)
    struct.pack_into("=I", data, 20, 0o1600)
    control(segment, 1, data)
    status(segment, 0o600)
finally:
    control(segment, 0x200000000)
control(segment, 2, data, errno.EINVAL)

if "signals" in flags:
    seen = []

    def delivered(*_):
        seen.append(True)

    signal.signal(signal.SIGALRM, delivered)
    signal.siginterrupt(signal.SIGALRM, False)
    for _ in range(5):
        remaining = [create() for _ in range(24)]
        try:
            signal.setitimer(signal.ITIMER_REAL, 0.0001, 0.0002)
            while remaining:
                control(remaining[-1], 0)
                remaining.pop()
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            for segment in remaining:
                lib.shmctl(segment, 0, None)
    assert seen

print(committed)
