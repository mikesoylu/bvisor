"""Timers during descriptor allocation and release must not strand aliases."""
import ctypes
import errno
import fcntl
import os
import resource
import signal
import socket

lib = ctypes.CDLL(None, use_errno=True)
lib.syscall.restype = ctypes.c_long
ticks = 0


def tick(*_):
    global ticks
    ticks += 1


def exercise(sources):
    # Use raw calls. An automatic retry from a library could hide a
    # cancelled notification or a leaked file description.
    vacant = os.dup(sources[0])
    os.close(vacant)
    original = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGUSR1})
    signal.signal(signal.SIGALRM, tick)
    signal.setitimer(signal.ITIMER_REAL, .001, .001)
    try:
        for i in range(384):
            fd = sources[i % len(sources)]
            op = i % 3
            if op == 0:
                alias = lib.syscall(32, fd)
            else:
                alias = lib.syscall(72, fd, fcntl.F_DUPFD if op == 1 else fcntl.F_DUPFD_CLOEXEC, 0)
            assert alias == vacant, ("dup", fd, alias, vacant, ctypes.get_errno(), i)
            result = lib.syscall(3, alias)
            assert result == 0, ("close", result, ctypes.get_errno(), i)
    finally:
        while True:
            try:
                signal.setitimer(signal.ITIMER_REAL, 0)
                break
            except OSError as exc:
                if exc.errno != errno.EINTR:
                    raise
    after = signal.pthread_sigmask(signal.SIG_SETMASK, original)
    assert after == original | {signal.SIGUSR1} and ticks > 0
    for fd in sources:
        assert os.fstat(fd)
    try:
        os.fstat(vacant)
    except OSError as exc:
        assert exc.errno == errno.EBADF
    else:
        raise AssertionError("live descriptor after close")


with socket.socketpair()[0] as left:
    file = os.memfd_create("lifetime")
    limit = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    high = fcntl.fcntl(file, fcntl.F_DUPFD_CLOEXEC, 531 if limit > 531 else 31)
    exercise([left.fileno(), file, high, high])
    os.close(high)
    os.close(file)
print("descriptor lifetime passed")
