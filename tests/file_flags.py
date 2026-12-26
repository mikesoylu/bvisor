"""Per-slot close-on-exec flags, including setters which leave an alias unchanged."""
import ctypes
import errno
import fcntl
import os
import sys
import threading

lib = ctypes.CDLL(None, use_errno=True)
call = lib.syscall
# Successive fixed replacements can take effect without a syscall
# exit stop. Closing the source must leave its offset and lock intact.
path = f'/tmp/redirection-{os.getpid()}'
saved = os.dup(0)
try:
    for index in range(8):
        with open(path, "w+b", buffering=0) as stream:
            stream.write(bytes([index]))
            stream.seek(0)
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            os.dup2(stream.fileno(), 0)
        assert os.read(0, 1) == bytes([index])
        assert os.lseek(0, 0, 1) == 1 and os.get_inheritable(0)
        with open(path, "rb", buffering=0) as other:
            try:
                fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                pass
            else:
                raise AssertionError("redirected lock missing")
        os.dup2(saved, 0)
finally:
    os.close(saved)
    os.unlink(path)

# F_GETFD can cache a path-only slot. An unchanged bit is not enough
# to make the ioctl interface valid for that kind of descriptor.
with open(path, "wb"):
    pass
pathfd = os.open(path, os.O_PATH)
assert os.fstat(pathfd).st_size == 0
for bit in (1, 0, 1):
    assert fcntl.fcntl(pathfd, fcntl.F_SETFD, bit) == 0
    for _ in range(2):
        assert fcntl.fcntl(pathfd, fcntl.F_GETFD) == bit
        assert call(16, pathfd, 0x5450 | bit, 0) == -1 and ctypes.get_errno() == errno.EBADF
os.close(pathfd)
os.unlink(path)

fd = os.memfd_create("slot-flags")
assert os.write(fd, b"ab") == 2
copy = os.dup(fd)
low = fcntl.fcntl(fd, fcntl.F_DUPFD, 64)
high = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 64)
assert (low, high) == (64, 65)


def flags():
    return tuple(fcntl.fcntl(slot, fcntl.F_GETFD) for slot in (fd, copy, low, high))


assert flags() == (1, 1, 0, 1)
for _ in range(12):
    # Only the low bit matters. Repeating a no-op must still reject an
    # invalid descriptor. The two ioctl commands ignore their argument.
    for bit in (0, 1):
        for repeat in range(2):
            assert fcntl.fcntl(fd, fcntl.F_SETFD, 0x102 | bit) == 0
            assert fcntl.ioctl(copy, 0x5450 | (bit ^ 1), 17) == 0
            assert flags() == (bit, 1 ^ bit, 0, 1)
        assert call(33, fd, fd) == fd and os.get_inheritable(fd) == (bit == 0)

assert call(436, low, low, 4) == 0
assert flags() == (1, 0, 1, 1)
assert call(436, high, low, 4) == -1 and ctypes.get_errno() == errno.EINVAL
assert os.dup2(copy, low) == low and os.dup2(fd, high, inheritable=False) == high
assert flags() == (1, 0, 0, 1)
assert call(436, low, high, 6) == 0 and flags() == (1, 0, 1, 1)
assert os.read(copy, 2) == b"" and os.lseek(low, 0, 0) == 0
assert os.read(high, 1) == b"a" and os.read(fd, 1) == b"b"
os.close(low)
for args in [(72, low, 2, 1), (16, low, 0x5450, 0), (16, low, 0x5451, 0)]:
    assert call(*args) == -1 and ctypes.get_errno() == errno.EBADF
assert os.dup2(copy, low) == low and flags() == (1, 0, 0, 1)


# Fork copies a private table. Changes, range setters and repeated
# getters in the child cannot update the parent's slot flags.
pid = os.fork()
if not pid:
    assert flags() == (1, 0, 0, 1)
    os.set_inheritable(fd, True)
    os.set_inheritable(copy, False)
    assert call(436, low, high, 4) == 0
    for _ in range(20):
        assert flags() == (0, 1, 1, 1)
    os._exit(0)
assert os.waitpid(pid, 0) == (pid, 0)
for _ in range(20):
    assert flags() == (1, 0, 0, 1)


def edit():
    os.set_inheritable(fd, True)
    assert call(272, 0x400) == 0
    os.set_inheritable(high, True)
    os.set_inheritable(copy, False)
    for _ in range(20):
        assert flags() == (0, 1, 0, 0)
    changed.append(flags())


changed = []
t = threading.Thread(target=edit)
t.start()
t.join()
assert changed == [(0, 1, 0, 0)] and flags() == (0, 0, 0, 1)
# The other task changed the flag of fd while sharing the table.
# Its subsequent unshare leaves us alone in the old table. No setter
# here should be necessary before a new F_GETFD observation is cached.
for _ in range(16):
    assert flags() == (0, 0, 0, 1)


def last_setter():
    os.set_inheritable(fd, False)
    os.set_inheritable(high, True)
    changed.append(flags())


t = threading.Thread(target=last_setter)
t.start()
t.join()
assert changed[-1] == (1, 0, 0, 0)
for _ in range(16):
    assert flags() == (1, 0, 0, 0)
os.set_inheritable(fd, True)
os.set_inheritable(high, False)
assert flags() == (0, 0, 0, 1)
# The last sibling left. Explicit unshare creates a fresh ownership
# boundary even though Linux can reuse the one-member file table.
assert call(272, 0x400) == 0
for _ in range(20):
    assert flags() == (0, 0, 0, 1)
os.execv(sys.executable, [sys.executable, "-ISB", "-c", f"""
import os
for slot in ({fd}, {copy}, {low}):
    for _ in range(20):
        assert os.get_inheritable(slot)
try:
    os.fstat({high})
except OSError as e:
    assert e.errno == 9
else:
    raise AssertionError("inherited closed slot")
print("file flags passed")
"""])
