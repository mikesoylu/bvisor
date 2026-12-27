"""Signal selector replacement, slot flags and wait queue wakeups."""

import ctypes as c
import errno
import fcntl
import os
import select
import signal
import struct
import sys


lib = c.CDLL(None, use_errno=True)
one, two = signal.SIGUSR1, signal.SIGUSR2
signal.pthread_sigmask(signal.SIG_BLOCK, {one, two})
first = c.c_ulong(1 << (one - 1))
second = c.c_ulong(1 << (two - 1))
extra = c.c_ulong(first.value | (1 << (signal.SIGKILL - 1)) | (1 << (signal.SIGSTOP - 1)))
both = os.O_NONBLOCK | os.O_CLOEXEC


def replace(fd, mask, modern=True, flags=0):
    result = lib.syscall(289 if modern else 282, fd, c.byref(mask), 8, flags)
    assert result >= 0 and (fd == -1 or result == fd), (fd, result, c.get_errno())
    return result


def error(code, nr, fd, mask, length=8, flags=0):
    assert lib.syscall(nr, fd, mask, length, flags) == -1
    assert c.get_errno() == code, (nr, fd, length, flags, code, c.get_errno())


def receive(fd, sig):
    data = os.read(fd, 128)
    assert len(data) == 128 and struct.unpack_from("I", data)[0] == sig


def empty(fd):
    try:
        os.read(fd, 128)
    except BlockingIOError:
        return
    raise AssertionError("unexpected signal")


fd = replace(-1, first, flags=both)
alias = os.dup(fd)
os.set_inheritable(alias, True)
assert not os.get_inheritable(fd)
stage = sys.argv[2] if len(sys.argv) > 2 else "single"
if stage in ("live", "reaped"):
    rd, wr = os.pipe()
    child = os.fork()
    if not child:
        os.close(wr)
        os._exit(0 if os.read(rd, 1) == b"!" else 1)
    os.close(rd)

    def finish():
        os.write(wr, b"!")
        os.close(wr)
        assert os.waitpid(child, 0) == (child, 0)

    if stage == "reaped":
        finish()
elif stage in ("files", "delegated", "failed", "signal_then_file"):
    watch = select.epoll()
    counter = os.eventfd(1, os.EFD_NONBLOCK)
    if stage == "delegated":
        # Target zero is outside the worker's private slot range.
        saved = os.dup(0)
        try:
            os.dup2(counter, 0)
            watch.register(0, select.EPOLLIN)
            assert watch.poll(0) == [(0, select.EPOLLIN)]
            watch.unregister(0)
        finally:
            os.dup2(saved, 0)
            os.close(saved)
    if stage == "signal_then_file":
        # An ordinary ADD must never undo a prior signal registration.
        watch.register(fd, select.EPOLLIN | select.EPOLLET)
    watch.register(counter, select.EPOLLIN)
    assert watch.poll(0) == [(counter, select.EPOLLIN)]
    watch.modify(counter, select.EPOLLIN | select.EPOLLET)
    assert watch.poll(0) == [(counter, select.EPOLLIN)]
    if stage == "failed":
        try:
            watch.register(counter, select.EPOLLIN)
        except FileExistsError:
            pass
        else:
            raise AssertionError("the second ADD must fail")
    watch.unregister(counter)
    os.close(counter)
    if stage == "signal_then_file":
        os.kill(os.getpid(), two)
        assert not watch.poll(0)
        replace(alias, second)
        assert watch.poll(0) == [(fd, select.EPOLLIN)]
        receive(fd, two)
        replace(fd, first)
    watch.close()
elif stage in ("joined", "watched"):
    import threading
    watch = select.epoll() if stage == "watched" else None

    def worker():
        if watch is not None:
            watch.register(fd, select.EPOLLIN | select.EPOLLET)

    thread = threading.Thread(target=worker)
    thread.start()
    thread.join()
    # A join can wake on clear_child_tid before the ptrace exit event.
    # Observe actual task removal before measuring the solitary path.
    import time
    deadline = time.monotonic() + 2
    while lib.syscall(200, thread.native_id, 0) == 0:
        assert time.monotonic() < deadline
        time.sleep(.001)
    assert c.get_errno() == errno.ESRCH
    if watch is not None:
        os.kill(os.getpid(), two)
        assert not watch.poll(0)
        replace(alias, second)
        assert watch.poll(0) == [(fd, select.EPOLLIN)]
        receive(fd, two)
        replace(fd, first)
        watch.close()

for _ in range(int(sys.argv[1])):
    replace(alias, second, flags=os.O_CLOEXEC)
    replace(fd, first, False, -1)
    replace(alias, extra, flags=both)
if stage == "live":
    finish()
assert os.get_inheritable(alias) and not os.get_inheritable(fd)
assert not os.get_blocking(alias) and not os.get_blocking(fd)
other = os.eventfd(0)
for slot in (-1, alias, other, -2):
    error(errno.EINVAL, 289, slot, None, 4, 1)
    error(errno.EFAULT, 289, slot, None, 8, 1)
    error(errno.EINVAL, 289, slot, c.byref(first), 8, 1)
    error(errno.EFAULT, 282, slot, None)
error(errno.EINVAL, 282, other, c.byref(first))
error(errno.EBADF, 289, -2, c.byref(first))
os.close(other)
error(errno.EBADF, 289, other, c.byref(first))
os.kill(os.getpid(), two)
empty(alias)
replace(alias, second)
receive(fd, two)
replace(fd, first, False)
os.close(alias)
alias = fcntl.fcntl(fd, fcntl.F_DUPFD, 64)
assert os.get_inheritable(alias)
replace(alias, first, flags=both)
assert os.get_inheritable(alias)
os.kill(os.getpid(), one)
receive(alias, one)

# A pending signal outside the selector becomes visible on an update.
# Reinstalling the same selector also wakes an edge-triggered watcher
# after the first readiness edge, before the signal has been consumed.
with select.epoll() as poller:
    poller.register(fd, select.EPOLLIN | select.EPOLLET)
    for _ in range(4):
        os.kill(os.getpid(), two)
        assert poller.poll(0) == []
        replace(alias, second)
        assert poller.poll(0) == [(fd, select.EPOLLIN)]
        assert poller.poll(0) == []
        replace(fd, second, False)
        assert poller.poll(0) == [(fd, select.EPOLLIN)]
        receive(alias, two)
        replace(alias, first)
        assert poller.poll(0) == []
os.close(alias)
os.close(fd)
