"""A pollable descriptor retains its own close-on-exec flag through aliases."""
import ctypes
import fcntl
import os
import resource
import select
import sys
import threading

lib = ctypes.CDLL(None, use_errno=True)


def verify(slot, expected, repeats=4):
    for _ in range(repeats):
        got = fcntl.fcntl(slot, fcntl.F_GETFD)
        assert got == expected, (slot, got, expected)
        assert fcntl.fcntl(slot, fcntl.F_SETFD, expected) == 0


def flip(slot, flag):
    fcntl.fcntl(slot, fcntl.F_SETFD, flag)


def check_aliases(fd, bit):
    assert fd >= 0, ctypes.get_errno()
    low = fcntl.fcntl(fd, fcntl.F_DUPFD, 12)
    floor = 513 if resource.getrlimit(resource.RLIMIT_NOFILE)[0] >= 1024 else 18
    high = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, floor)
    verify(fd, bit)
    verify(low, 0)
    verify(high, 1)
    assert os.dup2(high, high) == high
    verify(high, 1)
    child = os.fork()
    if not child:
        flip(low, 1)
        flip(high, 0)
        verify(fd, bit)
        verify(low, 1)
        verify(high, 0)
        os._exit(0)
    assert os.waitpid(child, 0) == (child, 0)
    verify(low, 0)
    verify(high, 1)
    flip(low, 1)
    verify(low, 1)
    verify(fd, bit)
    os.close(fd)
    fresh = os.eventfd(7, 0)
    assert fresh == fd
    verify(fresh, 0)
    assert os.eventfd_read(fresh) == 7
    verify(low, 1)
    os.close(fresh)
    os.close(high)
    os.close(low)


for flags in (0, os.O_CLOEXEC):
    for create in (lambda: lib.eventfd(2, flags), lambda: lib.timerfd_create(1, flags),
                   lambda: lib.inotify_init1(flags)):
        check_aliases(create(), int(flags != 0))

# A surviving table must learn the actual bit again.
for fd in (lib.eventfd(2, 0), lib.timerfd_create(1, 0), lib.inotify_init1(0)):
    verify(fd, 0)
    worker = threading.Thread(target=flip, args=(fd, 1))
    worker.start()
    worker.join()
    verify(fd, 1)
    os.close(fd)

# A private identity watch must not keep a closed event source ready.
with select.epoll() as ep:
    fd = os.eventfd(1, 0)
    alias = os.dup(fd)
    ep.register(fd, select.EPOLLIN)
    os.close(fd)
    assert ep.poll(0) == [(fd, select.EPOLLIN)]
    os.close(alias)
    assert ep.poll(0) == []

# Crossing the watch budget does not affect allocation or actual flags.
if resource.getrlimit(resource.RLIMIT_NOFILE)[0] >= 128:
    batch = [os.eventfd(0, os.O_CLOEXEC if i % 2 else 0) for i in range(70)]
    for i, fd in enumerate(batch):
        verify(fd, i % 2, 1)
        os.close(fd)

# Exec closes just the flagged alias. The survivor still owns the counter.
live = os.eventfd(17, 0)
gone = fcntl.fcntl(live, fcntl.F_DUPFD_CLOEXEC, 21)
os.execv(sys.executable, [sys.executable, "-ISB", "-c", f"""
import errno, fcntl, os
for _ in range(12):
    assert fcntl.fcntl({live}, fcntl.F_GETFD) == 0
try:
    fcntl.fcntl({gone}, fcntl.F_GETFD)
except OSError as exc:
    assert exc.errno == errno.EBADF
else:
    raise AssertionError("alias survived exec")
assert os.eventfd_read({live}) == 17
print("anonymous flags passed")
"""])
