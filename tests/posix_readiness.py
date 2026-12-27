"""Hold poll, select and level epoll on a queue across an ownership change."""
import ctypes as c
import os
import select
import socket
import struct
import time


lib = c.CDLL(None, use_errno=True)
name = f"/readiness-{os.getpid()}".encode()
queue = lib.mq_open(name, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600, (c.c_long * 8)(0, 4, 32))
assert queue >= 0 and lib.mq_unlink(name) == 0
alias = os.dup(queue)
wake = os.eventfd(0, os.EFD_NONBLOCK)
bits = c.c_ulong
duration = c.c_long * 2
assert max(queue, alias, wake) < 64


def receive(expected):
    data = c.create_string_buffer(32)
    limit = duration(*divmod(time.time_ns() + 30_000_000_000, 10**9))
    assert lib.mq_timedreceive(queue, data, 32, None, limit) == len(expected), c.get_errno()
    assert data.raw[:len(expected)] == expected


def ready(nr):
    wait = duration(25, 0)
    zero = bits()
    pair = (bits * 2)(c.addressof(zero), 8)
    if nr in (7, 271):
        entries = (bits * 3)(*[fd | select.POLLIN << 32 for fd in (queue, wake, alias)])
        timeout = 25000 if nr == 7 else wait
        n = lib.syscall(nr, entries, 3, timeout, c.byref(zero), c.c_size_t(8))
        assert n == 2 and [e >> 48 for e in entries] == [1, 0, 1], (nr, n, c.get_errno())
    elif nr in (23, 270):
        wanted = (1 << queue) | (1 << alias)
        readers = bits(wanted | (1 << wake))
        n = lib.syscall(nr, max(queue, alias, wake) + 1, c.byref(readers), None, None, wait, pair)
        assert n == 2 and readers.value == wanted, (nr, n, c.get_errno(), readers.value)
    else:
        with select.epoll() as ep:
            for fd in (wake, alias, queue):
                ep.register(fd, select.EPOLLIN)
            out = c.create_string_buffer(36)
            timeout = wait if nr == 441 else 25000
            n = lib.syscall(nr, ep.fileno(), out, 3, timeout, c.byref(zero), c.c_size_t(8))
            assert n == 2, (nr, n, c.get_errno())
            assert sorted(struct.unpack_from("=II", out, i * 12) for i in range(n)) == [(1, queue), (1, alias)]
    if nr in (23, 270, 271):
        unit = 10**6 if nr == 23 else 10**9
        assert 0 < wait[0] * unit + wait[1] < 25 * unit, list(wait)


child = os.fork()
if child == 0:
    receive(b"first")
    os._exit(0)
barrier()

# A timeout is final and must leave no retained registrations.
timeout = duration(0, 1_000_000)
entry = bits(alias | 1 << 32)
assert lib.syscall(271, c.byref(entry), 1, timeout, None, 8) == 0
assert entry.value >> 48 == 0 and timeout[:] == [0, 0]
watchers = []
for number in (7, 271, 23, 270, 232, 281, 441):
    pid = os.fork()
    if not pid:
        ready(number)
        os._exit(0)
    watchers.append(pid)
barrier()

# Drop the private depth while all seven waits are asleep. The first
# send satisfies only the receiver. All seven waits must see the second.
left, right = socket.socketpair()
with left, right:
    assert socket.send_fds(left, [b"x"], [alias]) == 1
    _, fds, _, _ = socket.recv_fds(right, 1, 1)
    assert len(fds) == 1
    passed = fds[0]
barrier()
assert lib.mq_send(passed, b"first", 5, 1) == 0
assert os.waitpid(child, 0) == (child, 0)
assert lib.mq_send(passed, b"second", 6, 2) == 0
for pid in watchers:
    assert os.waitpid(pid, 0) == (pid, 0)
receive(b"second")
for fd in (queue, alias, wake, passed):
    os.close(fd)
print("queue watchers passed", flush=True)
