"""Exercise private POSIX queue decisions inside a guest IPC namespace."""

import ctypes as c
import errno
import os
import statistics
import sys
import time


lib = c.CDLL(None, use_errno=True)
Attr = c.c_long * 8
Stamp = c.c_long * 2
policy = "--policy" in sys.argv
fd = lib.mq_open(b"/decisions", os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600, Attr(0, 1, 128))
assert fd >= 0 and lib.mq_unlink(b"/decisions") == 0
alias = os.dup(fd)
buf = c.create_string_buffer(129)


def check(expected, fn, *args):
    c.set_errno(0)
    rc = fn(*args)
    assert rc == -1 and c.get_errno() == expected, (rc, c.get_errno(), expected)


for _ in range(8):
    assert lib.mq_setattr(alias, Attr(os.O_NONBLOCK), None) == 0
    # The OCI decision runs first, including where Blood would otherwise
    # answer EAGAIN. Invalid sizes fail before the wait check as well.
    if policy:
        check(errno.EACCES, lib.mq_receive, fd, buf, 129, None)
    check(errno.EMSGSIZE, lib.mq_receive, fd, buf, 127, None)
    check(errno.EAGAIN, lib.mq_receive, fd, buf, 128, None)
    check(errno.EAGAIN, lib.mq_timedreceive, fd, buf, 128, None, Stamp())
    assert lib.mq_send(fd, b"ok", 2, 2) == 0
    if policy:
        check(errno.EACCES, lib.mq_send, fd, b"x", 1, 13)
    check(errno.EAGAIN, lib.mq_send, alias, b"x", 1, 1)
    check(errno.EAGAIN, lib.mq_timedsend, fd, b"x", 1, 1, Stamp())
    assert lib.mq_setattr(fd, Attr(), None) == 0
    check(errno.ETIMEDOUT, lib.mq_timedsend, alias, b"x", 1, 1, Stamp())
    assert lib.mq_receive(alias, buf, 128, None) == 2 and buf.raw[:2] == b"ok"
    check(errno.ETIMEDOUT, lib.mq_timedreceive, alias, buf, 128, None, Stamp())
end = time.time_ns() + 30_000_000
check(errno.ETIMEDOUT, lib.mq_timedreceive, alias, buf, 128, None, Stamp(*divmod(end, 1_000_000_000)))
assert time.time_ns() >= end

if "--timing" in sys.argv:
    assert lib.mq_setattr(alias, Attr(os.O_NONBLOCK), None) == 0

    def measure(operation, *args):
        samples = []
        for _ in range(5):
            start = time.perf_counter_ns()
            for _ in range(256):
                check(errno.EAGAIN, operation, *args)
            samples.append((time.perf_counter_ns() - start) / 256)
        return round(statistics.median(samples))

    print("empty receive (ns)", measure(lib.mq_receive, fd, buf, 128, None))
    assert lib.mq_send(fd, b"ok", 2, 2) == 0
    print("full send (ns)", measure(lib.mq_send, alias, b"x", 1, 1))
