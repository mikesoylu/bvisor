"""Watch keys include descriptor numbers, locks belong to open descriptions."""
import ctypes as c
import errno
import fcntl
import os
import select
import signal
import struct


def error(code, fn, *args):
    try:
        fn(*args)
    except OSError as exc:
        assert exc.errno == code, (fn, exc.errno, code)
    else:
        raise AssertionError((fn, args))


lib = c.CDLL(None, use_errno=True)
with select.epoll() as ep:
    fd = os.eventfd(0, os.EFD_NONBLOCK)
    dup = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 48)
    ep.register(fd, select.EPOLLIN)
    ep.register(dup, select.EPOLLIN | select.EPOLLONESHOT)
    error(errno.EEXIST, ep.register, fd, select.EPOLLIN)
    assert lib.syscall(233, ep.fileno(), 3, dup, 0) == -1 and c.get_errno() == errno.EFAULT
    os.eventfd_write(fd, 1)
    assert sorted(ep.poll(0)) == [(fd, select.EPOLLIN), (dup, select.EPOLLIN)]
    assert ep.poll(0) == [(fd, select.EPOLLIN)]
    ep.modify(dup, select.EPOLLOUT)
    assert sorted(ep.poll(0)) == [(fd, select.EPOLLIN), (dup, select.EPOLLOUT)]
    # The registration survives the loss of one descriptor. An unrelated
    # eventfd installed at its old slot gets a different key.
    os.close(fd)
    assert os.eventfd(0) == fd
    error(errno.ENOENT, ep.modify, fd, select.EPOLLIN)
    ep.register(fd, select.EPOLLOUT)
    assert sorted(ep.poll(0)) == [(fd, select.EPOLLIN), (fd, select.EPOLLOUT), (dup, select.EPOLLOUT)]
    ep.unregister(fd)
    os.dup2(dup, fd)
    ep.unregister(fd)
    ep.unregister(dup)
    os.close(fd)
    os.close(dup)
    assert not ep.poll(0)
    r, w = os.pipe()
    other = os.dup(2)
    try:
        os.dup2(r, 2)
        ep.register(2, select.EPOLLIN)
        os.write(w, b"x")
        assert ep.poll(0) == [(2, select.EPOLLIN)]
        ep.unregister(2)
    finally:
        os.dup2(other, 2)
        for f in (r, w, other):
            os.close(f)

    # A signalfd's wakeup queue belongs to the application thread.
    mask = c.c_ulong(1 << (signal.SIGUSR1 - 1))
    old = signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGUSR1])
    sigfd = lib.syscall(289, -1, c.byref(mask), 8, os.O_NONBLOCK)
    assert sigfd >= 0, c.get_errno()
    ep.register(sigfd, select.EPOLLIN)
    os.kill(os.getpid(), signal.SIGUSR1)
    assert ep.poll(1) == [(sigfd, select.EPOLLIN)]
    assert struct.unpack_from("I", os.read(sigfd, 128))[0] == signal.SIGUSR1
    ep.unregister(sigfd)
    os.close(sigfd)
    signal.pthread_sigmask(signal.SIG_SETMASK, old)

with open("/tmp/locks", "wb") as writer, open("/tmp/locks", "rb") as reader:
    alias = os.dup(writer.fileno())
    fcntl.flock(writer, fcntl.LOCK_EX | fcntl.LOCK_NB)
    error(errno.EAGAIN, fcntl.flock, reader, fcntl.LOCK_SH | fcntl.LOCK_NB)
    fcntl.flock(alias, fcntl.LOCK_UN)
    fcntl.flock(reader, fcntl.LOCK_SH | fcntl.LOCK_NB)
    fcntl.flock(alias, fcntl.LOCK_SH | fcntl.LOCK_NB)
    fcntl.flock(reader, fcntl.LOCK_UN)
    writer.close()
    error(errno.EAGAIN, fcntl.flock, reader, fcntl.LOCK_EX | fcntl.LOCK_NB)
    os.close(alias)
    fcntl.flock(reader, fcntl.LOCK_EX | fcntl.LOCK_NB)
    fcntl.flock(reader, fcntl.LOCK_UN)
# OFD records follow the open description, unlike POSIX process locks.
def record(kind, start=0, length=0, base=os.SEEK_SET, owner=0):
    return struct.pack("=hh4xqqi4x", kind, base, start, length, owner)


def conflict(fd, first=0, length=0):
    data = fcntl.fcntl(fd, fcntl.F_OFD_GETLK, record(fcntl.F_WRLCK, first, length))
    return struct.unpack("=hh4xqqi4x", data)


with open("/tmp/locks", "r+b") as first, open("/tmp/locks", "r+b") as other:
    a, b = first.fileno(), other.fileno()
    alias = os.dup(a)
    os.ftruncate(a, 128)
    os.lseek(a, 64, 0)
    setlk = fcntl.F_OFD_SETLK
    fcntl.fcntl(alias, setlk, record(fcntl.F_WRLCK, -8, -6, os.SEEK_CUR))
    assert conflict(b) == (fcntl.F_WRLCK, 0, 50, 6, -1)
    assert conflict(a)[0] == fcntl.F_UNLCK
    assert conflict(b, 56, 10)[0] == fcntl.F_UNLCK
    # A classic process-owned request conflicts even with an OFD lock
    # placed on the same description. Uncontested queries keep the
    # caller's entire input except for l_type, including its PID bytes.
    query = record(fcntl.F_WRLCK, owner=456)
    for check in (a, alias, b):
        assert fcntl.fcntl(check, fcntl.F_GETLK, query) == record(fcntl.F_WRLCK, 50, 6, owner=-1)
        raw = bytearray(record(fcntl.F_RDLCK, -3, 3, os.SEEK_END, -123))
        raw[4:8] = b"abcd"
        raw[28:] = b"efgh"
        assert fcntl.fcntl(check, fcntl.F_GETLK, bytes(raw)) == struct.pack("h", fcntl.F_UNLCK) + raw[2:]
    error(errno.EINVAL, fcntl.fcntl, a, fcntl.F_GETLK, record(fcntl.F_UNLCK))
    assert lib.syscall(72, a, fcntl.F_GETLK, 0) == -1 and c.get_errno() == errno.EFAULT
    error(errno.EAGAIN, fcntl.fcntl, b, setlk, record(fcntl.F_RDLCK, 51, 1))
    error(errno.EINVAL, fcntl.fcntl, a, setlk, record(fcntl.F_WRLCK, owner=1))
    assert lib.syscall(72, b, setlk, 0) == -1 and c.get_errno() == errno.EFAULT
    first.close()
    assert conflict(b)[-1] == -1
    fcntl.fcntl(alias, setlk, record(fcntl.F_UNLCK))
    assert conflict(b)[0] == fcntl.F_UNLCK
    fcntl.fcntl(alias, setlk, record(fcntl.F_RDLCK, -10, 0, os.SEEK_END))
    assert conflict(b) == (fcntl.F_RDLCK, 0, 118, 0, -1)
    os.close(alias)
    assert conflict(b)[0] == fcntl.F_UNLCK
    # F_OFD_GETLK must return a guest PID for a classic POSIX conflict.
    fcntl.lockf(b, fcntl.LOCK_EX | fcntl.LOCK_NB)
    assert conflict(b)[-1] == os.getpid()
    assert fcntl.fcntl(b, fcntl.F_GETLK, query) == record(fcntl.F_UNLCK, owner=456)
    pid = os.fork()
    if not pid:
        answer = fcntl.fcntl(b, fcntl.F_GETLK, query)
        os._exit(int(answer != record(fcntl.F_WRLCK, owner=os.getppid())))
    assert os.waitpid(pid, 0) == (pid, 0)
    fcntl.lockf(b, fcntl.LOCK_UN)

    # A contended blocking request sleeps in the caller. The lock
    # owner can keep running and the wait remains interruptible.
    waiter = os.open("/tmp/locks", os.O_RDWR)
    wait = fcntl.F_OFD_SETLKW
    fcntl.fcntl(b, wait, record(fcntl.F_WRLCK))
    def interrupt(signum, frame):
        raise InterruptedError(errno.EINTR, "interrupted lock")
    previous = signal.signal(signal.SIGALRM, interrupt)
    try:
        signal.setitimer(signal.ITIMER_REAL, 0.04)
        error(errno.EINTR, fcntl.fcntl, waiter, wait, record(fcntl.F_WRLCK))
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
    assert conflict(waiter)[-1] == -1
    fcntl.fcntl(b, wait, record(fcntl.F_UNLCK))
    fcntl.fcntl(waiter, wait, record(fcntl.F_WRLCK))
    assert conflict(b)[-1] == -1
    os.close(waiter)
    assert conflict(b)[0] == fcntl.F_UNLCK

notifier = lib.syscall(294, os.O_NONBLOCK)
assert notifier >= 0, c.get_errno()
os.chdir("/tmp")
os.symlink("locks", "alias")
wd = lib.syscall(254, notifier, b"alias", 2)
assert wd >= 1, c.get_errno()
assert lib.syscall(254, notifier, b"locks", 2 | 0x02000000) == wd
assert lib.syscall(254, notifier, b"locks", 2 | 0x01000000) == -1 and c.get_errno() == errno.ENOTDIR
assert lib.syscall(254, notifier, b"locks", 2 | 0x10000000) == -1 and c.get_errno() == errno.EEXIST
os.rename("locks", "moved")
with open("moved", "wb") as f:
    f.write(b"x")
assert struct.unpack_from("iI", os.read(notifier, 512)) == (wd, 2)
assert lib.syscall(255, notifier, wd) == 0
assert struct.unpack_from("iI", os.read(notifier, 512)) == (wd, 0x8000)
assert lib.syscall(255, notifier, wd) == -1 and c.get_errno() == errno.EINVAL
os.close(notifier)
print("file watches passed")
