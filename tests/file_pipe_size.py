"""Only a newly created guest pipe can change capacity."""
import ctypes
import errno
import fcntl
import os
import resource
import sys
import threading
import time


def capacity(fd):
    return fcntl.fcntl(fd, fcntl.F_GETPIPE_SZ)


def resize(fd, size, error=None):
    try:
        result = fcntl.fcntl(fd, fcntl.F_SETPIPE_SZ, size)
    except OSError as exc:
        assert exc.errno == error, (fd, size, error, exc)
    else:
        assert error is None, (fd, size, result)
        return result


lib = ctypes.CDLL(None, use_errno=True)
tracked = sys.argv[1] == "tracked"
# The supervisor must not extend this permission to any inherited
# pipe, including both ends of a pair supplied by the same caller.
for target in [1, *map(int, sys.argv[2:])]:
    old = capacity(target)
    resize(target, 4096, errno.EPERM)
    assert capacity(target) == old
    with os.fdopen(os.dup(target), "rb" if target == 31 else "wb", buffering=0) as alias:
        resize(alias.fileno(), 4096, errno.EPERM)

def virtual_range(r, w):
    # No virtual device is involved. Both the source and destination
    # can independently be in the range used by FUSE and UDP.
    if resource.getrlimit(resource.RLIMIT_NOFILE)[0] < 640:
        return
    high = fcntl.fcntl(w, fcntl.F_DUPFD_CLOEXEC, 520)
    for source in (w, high):
        assert resize(source, 4096) == 4096
        aliases = [
            (lib.syscall(32, source), True),
            (fcntl.fcntl(source, fcntl.F_DUPFD, 0), True),
            (fcntl.fcntl(source, fcntl.F_DUPFD_CLOEXEC, 0), False),
            (fcntl.fcntl(source, fcntl.F_DUPFD, 90), True),
            (fcntl.fcntl(source, fcntl.F_DUPFD_CLOEXEC, 530), False),
            (os.dup2(source, 71), True),
            (os.dup2(source, 72, inheritable=False), False),
            (os.dup2(source, 610), True),
            (os.dup2(source, 611, inheritable=False), False),
        ]
        for fd, inherit in aliases:
            assert fd >= 0 and os.get_inheritable(fd) == inherit, (source, fd)
            assert resize(fd, 8192) == 8192 and capacity(r) == 8192, (source, fd)
            assert resize(r, 4096) == 4096
            assert os.write(fd, b"ok") == 2 and os.read(r, 2) == b"ok"
            os.dup2(1, fd)
            resize(fd, 4096, errno.EPERM)
            os.close(fd)
    assert lib.syscall(33, high, high) == high and not os.get_inheritable(high)
    assert lib.syscall(292, w, high, 1) == -1 and ctypes.get_errno() == errno.EINVAL
    assert not os.get_inheritable(high)
    os.close(high)


for flags in (0, os.O_CLOEXEC | os.O_NONBLOCK):
    r, w = os.pipe2(flags)
    if not tracked:
        resize(w, 4096, errno.EPERM)
        os.close(w)
        os.close(r)
        continue
    assert resize(w, 4097) == 8192
    assert capacity(r) == 8192
    assert os.write(w, b"a" * 4097) == 4097
    resize(r, 4096, errno.EBUSY)
    assert os.read(r, 4097) == b"a" * 4097
    assert resize(r, 0) == 4096 and capacity(w) == 4096
    resize(w, 1048577, errno.EPERM)
    assert lib.syscall(72, w, 1031, ctypes.c_uint64((1 << 32) + 4096)) == -1
    assert ctypes.get_errno() == errno.EPERM
    virtual_range(r, w)
    copy = os.dup(w)
    other = os.dup2(r, 47, inheritable=False)
    os.close(w)
    os.close(r)
    assert resize(copy, 8192) == 8192 and capacity(other) == 8192
    pid = os.fork()
    if pid == 0:
        os._exit(0 if resize(other, 4096) == 4096 else 8)
    assert os.waitpid(pid, 0) == (pid, 0)
    assert capacity(copy) == 4096
    # Recycle the slot onto an inherited pipe. No authority follows.
    os.dup2(1, copy)
    resize(copy, 8192, errno.EPERM)
    os.close(copy)
    assert os.read(other, 1) == b""
    os.close(other)

r, w = os.pipe()
done = threading.Event()
worker = threading.Thread(target=done.wait)
worker.start()
try:
    resize(w, 4096, errno.EPERM)
finally:
    done.set()
    worker.join()
if tracked:
    # pthread_join can return before the tracer consumes the exit event.
    # Permission stays conservative until the last peer has left.
    deadline = time.monotonic() + 1
    while True:
        try:
            assert fcntl.fcntl(r, fcntl.F_SETPIPE_SZ, 4096) == 4096
            break
        except PermissionError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(.002)
    # The original pipe proved that the tracer saw the last peer go
    # away. A fresh pair can now be verified at both creation stops.
    new_r, new_w = os.pipe()
    new_alias = fcntl.fcntl(new_w, fcntl.F_DUPFD, 10)
    assert resize(new_alias, 4096) == 4096 and capacity(new_r) == 4096
    for fd in (new_r, new_w, new_alias):
        os.close(fd)
os.close(w)
os.close(r)
print("pipe sizes passed")
