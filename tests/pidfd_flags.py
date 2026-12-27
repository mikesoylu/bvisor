"""Process handle slots are independent even when they name the same task."""
import ctypes
import errno
import fcntl
import os
import select

lib = ctypes.CDLL(None, use_errno=True)


def copy(fd):
    alias = lib.syscall(438, this, fd, 0)
    assert alias >= 0, (fd, ctypes.get_errno())
    return alias


def verify(fd, bit):
    for _ in range(8):
        assert fcntl.fcntl(fd, fcntl.F_GETFD) == bit
        assert fcntl.fcntl(fd, fcntl.F_SETFD, bit) == 0


this = os.pidfd_open(os.getpid())
verify(this, 1)
other = os.pidfd_open(os.getpid(), os.O_NONBLOCK)
verify(other, 1)
os.set_inheritable(other, True)
alias = copy(other)
low = fcntl.fcntl(other, fcntl.F_DUPFD, 14)
verify(this, 1)
verify(other, 0)
verify(alias, 1)
verify(low, 0)
assert os.get_blocking(this) and not os.get_blocking(alias)
os.set_blocking(low, True)
assert os.get_blocking(alias) and os.get_blocking(other)
os.close(other)
new = os.pidfd_open(os.getpid(), os.O_NONBLOCK)
assert new == other and not os.get_blocking(new) and os.get_blocking(alias)
verify(new, 1)
verify(low, 0)
verify(alias, 1)
os.close(low)
os.close(alias)
os.close(new)

# The weak registration cannot consume readiness or keep a
# live reference to a reaped task. A child has its own flag bits.
reader, writer = os.pipe()
child = os.fork()
if not child:
    os.close(writer)
    os.set_inheritable(this, True)
    verify(this, 0)
    assert os.read(reader, 1) == b""
    os._exit(17)
os.close(reader)
try:
    handle = os.pidfd_open(child)
    clone = copy(handle)
    os.set_inheritable(handle, True)
    verify(this, 1)
    verify(handle, 0)
    verify(clone, 1)
    observer = select.poll()
    observer.register(clone, select.POLLIN)
    assert observer.poll(0) == []
    os.close(writer)
    writer = -1
    assert dict(observer.poll(5000))[clone] & select.POLLIN
    result = os.waitid(os.P_PIDFD, handle, os.WEXITED | os.WNOWAIT)
    assert (result.si_pid, result.si_status) == (child, 17)
    assert os.waitpid(child, 0) == (child, 17 << 8)
    child = 0
    verify(handle, 0)
    verify(clone, 1)
    assert dict(observer.poll(0))[clone] & select.POLLIN
    os.close(clone)
    os.close(handle)
finally:
    if writer >= 0:
        os.close(writer)
    if child:
        os.waitpid(child, 0)

# Self copies preserve the description for anonymous objects too.
counter = os.eventfd(4, 0)
dup = copy(counter)
verify(dup, 1)
verify(counter, 0)
assert os.eventfd_read(dup) == 4
os.close(dup)
os.close(counter)
assert lib.syscall(438, this, -1, 0) == -1 and ctypes.get_errno() == errno.EBADF
assert lib.syscall(438, this, this, 1) == -1 and ctypes.get_errno() == errno.EINVAL
os.close(this)
print("pidfd flags passed")
