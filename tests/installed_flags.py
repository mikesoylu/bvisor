"""A signalfd or eventpoll slot must keep no extra kernel watcher."""
import ctypes as c
import errno
import fcntl
import os
import select
import signal

lib = c.CDLL(None, use_errno=True)
bit = c.c_ulong(1 << (signal.SIGUSR1 - 1))
signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGUSR1})


def call(nr, *args):
    result = lib.syscall(nr, *args)
    if result < 0:
        raise OSError(c.get_errno(), (nr, args))
    return result


def create(nr, flags):
    if nr in (282, 289):
        return call(nr, -1, c.byref(bit), 8, flags)
    return call(nr, 1 if nr == 213 else flags)


def check(fd, expected):
    for _ in range(8):
        assert call(72, c.c_ulong((3 << 32) | fd), c.c_ulong((2 << 32) | 1)) == expected


for nr in (213, 282, 289, 291):
    for flags in ((0,) if nr in (213, 282) else (0, os.O_CLOEXEC)):
        fd = create(nr, flags)
        expected = int(bool(flags))
        check(fd, expected)
        alias = call(32, fd)
        check(alias, 0)
        if nr in (282, 289):
            assert call(nr, alias, c.byref(bit), 8, 0) == alias
            os.kill(os.getpid(), signal.SIGUSR1)
            assert int.from_bytes(os.read(fd, 128)[:4], "little") == signal.SIGUSR1
        else:
            # Updating a watch on the same description cannot change
            # the original slot's close-on-exec flag.
            r, w = os.pipe()
            with select.epoll.fromfd(os.dup(alias)) as watches:
                watches.register(r, select.EPOLLIN)
                os.write(w, b"1")
                assert watches.poll(0) == [(r, select.EPOLLIN)]
            os.close(r)
            os.close(w)
        check(fd, expected)
        # A repeat uses the slot bit. A change is visible on this
        # descriptor after the native return, never on another alias.
        call(72, fd, fcntl.F_SETFD, expected | 0x1000)
        call(72, fd, fcntl.F_SETFD, 1 - expected)
        check(fd, 1 - expected)
        check(alias, 0)
        more = call(72, fd, fcntl.F_DUPFD_CLOEXEC, 32)
        check(more, 1)
        fcntl.ioctl(more, 0x5450)
        check(more, 0)
        assert call(292, alias, more, os.O_CLOEXEC) == more
        check(more, 1)
        assert call(33, fd, more) == more
        check(more, 0)
        assert call(33, more, more) == more
        check(more, 0)
        fcntl.ioctl(more, 0x5451)
        check(more, 1)
        check(fd, 1 - expected)
        os.close(more)
        plain = call(72, alias, fcntl.F_DUPFD, 32)
        assert plain == more
        check(plain, 0)
        os.close(plain)
        os.close(alias)
        os.close(fd)

for op in ("ioctl", "replace", "range", "failed", "reuse"):
    fd = create(289, 0)
    check(fd, 0)
    if op == "ioctl":
        fcntl.ioctl(fd, 0x5451)
    elif op == "replace":
        other = create(291, os.O_CLOEXEC)
        call(292, other, fd, os.O_CLOEXEC)
        os.close(other)
    elif op == "range":
        call(436, fd, fd, 4)
    elif op == "failed":
        assert lib.syscall(33, -1, fd) == -1 and c.get_errno() == errno.EBADF
        check(fd, 0)
        fcntl.fcntl(fd, fcntl.F_SETFD, 1)
    else:
        os.close(fd)
        assert os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC) == fd
    check(fd, 1)
    os.close(fd)

# A full cache or a high slot does not affect the actual flag.
fd = create(291, 0)
copies = [call(72, fd, fcntl.F_DUPFD_CLOEXEC, 32) for _ in range(69)]
for n, copy in enumerate(copies):
    assert call(72, copy, fcntl.F_GETFD) == 1
    call(72, copy, fcntl.F_SETFD, n & 1)
    assert call(72, copy, fcntl.F_GETFD) == (n & 1)
    os.close(copy)
check(fd, 0)
os.close(fd)

# A fork creates a new table and does not copy a trusted birth record.
fd = create(291, os.O_CLOEXEC)
pid = os.fork()
if not pid:
    check(fd, 1)
    os.set_inheritable(fd, True)
    check(fd, 0)
    os._exit(0)
assert os.waitpid(pid, 0) == (pid, 0)
check(fd, 1)
os.close(fd)
print("installed flags passed")
