"""Exclusive file creation under ordinary timer delivery."""
import ctypes
import errno
import os
import signal
import stat
import sys

seen = 0
lib = ctypes.CDLL(None, use_errno=True)
lib.syscall.restype = ctypes.c_long


def create(directory, name, variant):
    flags = os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_CLOEXEC
    if variant == 0:
        return os.open(name, flags, 0o600, dir_fd=directory)
    if variant == 1:
        fd = lib.syscall(2, name, flags, 0o600, 0, 0, 0)
    else:
        how = (ctypes.c_ulong * 3)(flags, 0o600, 8)
        fd = lib.syscall(437, directory, name, how, ctypes.sizeof(how), 0, 0)
    assert fd >= 0, (variant, ctypes.get_errno())
    return fd


def on_tick(*_):
    global seen
    seen += 1


signal.signal(signal.SIGALRM, on_tick)
signal.siginterrupt(signal.SIGALRM, False)
os.chdir("/tmp")
directory = os.open(".", os.O_DIRECTORY | os.O_RDONLY)
os.umask(0o027)
original = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGUSR2})
current = original | {signal.SIGUSR2}
quiet = sys.argv[1:] == ["quiet"]
if not quiet:
    signal.setitimer(signal.ITIMER_REAL, .0005, .0005)
try:
    for i in range(512):
        path = f"exclusive-{i}".encode()
        fd = create(directory, path, i % 3)
        assert not os.get_inheritable(fd)
        assert stat.S_IMODE(os.fstat(fd).st_mode) == 0o600
        assert os.write(fd, b"once") == 4
        os.close(fd)
        if i % 16 == 0:
            try:
                os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError as exc:
                assert exc.errno == errno.EEXIST
            else:
                raise AssertionError("reopened an existing exclusive name")
            assert signal.pthread_sigmask(signal.SIG_BLOCK, set()) == current
        if i & 1:
            fd = lib.syscall(85, path, 0o644, 0, 0, 0, 0)
            assert fd >= 0 and os.get_inheritable(fd)
            assert os.fstat(fd).st_size == 0
            os.close(fd)
        else:
            with open(path, "wb") as f:
                assert f.tell() == 0 and os.fstat(f.fileno()).st_size == 0
        os.unlink(path)
finally:
    signal.setitimer(signal.ITIMER_REAL, 0)
    os.close(directory)
    assert signal.pthread_sigmask(signal.SIG_SETMASK, original) == current
assert bool(seen) != quiet
print("exclusive creates passed")
