"""Run with the integration barrier while full and empty queues are blocked."""
import ctypes as c
import errno
import os
import signal
import select
import socket
import time

lib = c.CDLL(None, use_errno=True)
attr = c.c_long * 8
stamp = c.c_long * 2
size = 64
buf = c.create_string_buffer(size)
priority = c.c_uint()


def limit(ns=20_000_000_000):
    return stamp(*divmod(time.time_ns() + ns, 1_000_000_000))


def queue():
    name = ("/mixed-%d" % os.getpid()).encode()
    fd = lib.mq_open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600, attr(0, 1, size))
    assert fd >= 0 and lib.mq_unlink(name) == 0
    return fd


def post(fd, value):
    assert lib.mq_timedsend(fd, bytes([value]), 1, value, limit()) == 0, c.get_errno()


def take(fd, value):
    assert lib.mq_timedreceive(fd, buf, size, c.byref(priority), limit()) == 1, c.get_errno()
    assert buf[0] == bytes([value]) and priority.value == value


def export(fd):
    left, right = socket.socketpair()
    with left, right:
        assert socket.send_fds(left, [b"x"], [fd]) == 1
        data, fds, _, _ = socket.recv_fds(right, 1, 1)
        assert data == b"x" and len(fds) == 1
    return fds[0]


queues = [queue() for _ in range(6)]
# Expose one sender before queuing and a non-adjacent receiver later.
sent = export(queues[1])
pids = []
for i, fd in enumerate(queues):
    if i % 2:
        post(fd, i)
    pid = os.fork()
    if not pid:
        if i == 2:
            signal.signal(signal.SIGUSR1, lambda *_: None)
            rc = lib.mq_timedreceive(fd, buf, size, None, limit())
            assert rc == -1 and c.get_errno() == errno.EINTR, (rc, c.get_errno())
        elif i % 2:
            post(fd, i + 10)
        else:
            take(fd, i + 10)
        os._exit(0)
    pids.append(pid)


def readiness():
    # Include the exported queue in the same array. Its current Linux
    # depth and the private waiters' occupancy must agree on the masks.
    for nr in (7, 271):
        for timed in (True, False):
            bits = select.POLLIN | select.POLLOUT
            rows = (c.c_ulong * 6)(*[fd | bits << 32 for fd in queues])
            duration = stamp(4, 0)
            timeout = 4000 if timed else -1
            if nr == 271:
                timeout = duration if timed else None
            assert lib.syscall(nr, rows, len(rows), timeout, c.c_void_p(), c.c_size_t(8)) == 6
            assert [v >> 48 for v in rows] == [select.POLLOUT, select.POLLIN] * 3
            if nr == 271 and timed:
                assert 0 < duration[0] * 10**9 + duration[1] < 4 * 10**9


barrier()
readiness()
received = export(queues[4])
readiness()
barrier()
os.kill(pids[2], signal.SIGUSR1)
assert os.waitpid(pids[2], 0) == (pids[2], 0)
# Interruptions must release exactly their own pins. The same queue
# can time out and exchange a new message while the others stay asleep.
until = time.time_ns() + 25_000_000
assert lib.mq_timedreceive(queues[2], buf, size, None, stamp(*divmod(until, 10**9))) == -1
assert c.get_errno() == errno.ETIMEDOUT and time.time_ns() >= until
post(queues[2], 42)
take(queues[2], 42)

for i in (5, 0, 4, 1, 3):
    fd = sent if i == 1 else received if i == 4 else queues[i]
    if i % 2:
        take(fd, i)
        take(fd, i + 10)
    else:
        post(fd, i + 10)
    assert os.waitpid(pids[i], 0) == (pids[i], 0)
for fd in queues + [sent, received]:
    attrs = attr()
    assert lib.mq_getattr(fd, attrs) == 0 and attrs[3] == 0
    os.close(fd)
os.write(1, b"mixed queue waits passed\n")
