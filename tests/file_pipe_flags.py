"""Flags follow the slot even when both ends have the same pipe inode."""
import ctypes
import errno
import fcntl
import os
import resource
import signal
import stat
import struct
import sys
import threading

call = ctypes.CDLL(None, use_errno=True).syscall


def check(slot, bit):
    for _ in range(4):
        assert fcntl.fcntl(slot, fcntl.F_GETFD) == bit, (slot, bit)


# Use raw fstat so this covers the descriptor ABI on libc versions
# that normally implement os.fstat using newfstatat or statx.
pair = (ctypes.c_int * 2)()
assert call(293, pair, 0x10) == -1 and ctypes.get_errno() == errno.EINVAL
assert call(22, 0) == -1 and ctypes.get_errno() == errno.EFAULT
for nr, flags in ((22, 0), (293, 0), (293, os.O_NONBLOCK), (293, os.O_DIRECT),
                  (293, os.O_CLOEXEC), (293, os.O_NONBLOCK | os.O_DIRECT | os.O_CLOEXEC)):
    assert call(nr, pair, flags if nr == 293 else -1) == 0
    read, write = pair
    assert read != write
    for end in (read, write):
        check(end, int(bool(flags & os.O_CLOEXEC)))
        expected = flags & (os.O_NONBLOCK | (os.O_DIRECT if end == write else 0))
        assert fcntl.fcntl(end, fcntl.F_GETFL) == (expected | int(end == write))
        for _ in range(4):
            data = ctypes.create_string_buffer(144)
            assert call(5, end, data) == 0
            dev, ino, nlink, mode = struct.unpack_from("=QQQI", data)
            assert stat.S_ISFIFO(mode) and (dev, ino) == (os.fstat(read).st_dev, os.fstat(write).st_ino)
    os.close(write)
    assert os.read(read, 1) == b""
    os.close(read)
    assert call(5, write, data) == -1 and ctypes.get_errno() == errno.EBADF

rd, wr = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
for _ in range(6):
    for bit in (0, 1):
        for _ in range(2):
            assert fcntl.fcntl(rd, fcntl.F_SETFD, bit) == 0
            assert fcntl.ioctl(wr, 0x5450 | (1 ^ bit), 0) == 0
            check(rd, bit)
            check(wr, 1 ^ bit)

# A replacement within the same pipe can change direction and flags.
for slot in (48, 512, 1024):
    if slot >= resource.getrlimit(resource.RLIMIT_NOFILE)[0]:
        continue
    os.dup2(rd, slot, inheritable=False)
    check(slot, 1)
    os.dup2(wr, slot)
    check(slot, 0)
    assert os.write(slot, b"p") == 1
    os.dup2(rd, slot)
    check(slot, 0)
    assert os.read(slot, 1) == b"p"
    assert call(436, slot, slot, 4) == 0
    check(slot, 1)
    os.close(slot)
    assert call(72, slot, 2, 1) == -1 and ctypes.get_errno() == errno.EBADF

pid = os.fork()
if not pid:
    check(rd, 1)
    check(wr, 0)
    os.set_inheritable(rd, True)
    os.set_inheritable(wr, False)
    check(rd, 0)
    check(wr, 1)
    os._exit(0)
assert os.waitpid(pid, 0) == (pid, 0)
check(rd, 1)
check(wr, 0)
os.close(wr)
assert os.read(rd, 1) == b""
os.close(rd)

# The last reader must disappear even when the supervisor learned its
# slot. SIGPIPE is delivered to the writer, including a forked writer.
rd, wr = os.pipe2(os.O_NONBLOCK)
check(rd, 0)
check(wr, 0)
os.close(rd)
try:
    os.write(wr, b"x")
except BrokenPipeError:
    pass
else:
    raise AssertionError("extra reader")
pid = os.fork()
if not pid:
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    os.write(wr, b"y")
    os._exit(99)
assert os.waitpid(pid, 0) == (pid, signal.SIGPIPE)
os.close(wr)

rd, wr = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
check(rd, 1)
check(wr, 1)
done = []


def change():
    os.set_inheritable(rd, True)
    assert call(272, 0x400) == 0
    os.set_inheritable(rd, False)
    os.set_inheritable(wr, True)
    check(rd, 1)
    check(wr, 0)
    done.append(True)


thread = threading.Thread(target=change)
thread.start()
thread.join()
assert done
check(rd, 0)
check(wr, 1)
assert call(272, 0x400) == 0
check(rd, 0)
check(wr, 1)
os.execv(sys.executable, [sys.executable, "-ISB", "-c", f"""
import fcntl, os
for _ in range(12):
    assert fcntl.fcntl({rd}, fcntl.F_GETFD) == 0
assert os.read({rd}, 1) == b""
print("pipe flags passed")
"""])
