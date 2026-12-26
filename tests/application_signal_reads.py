"""Signal queue and alias behavior for read and readv."""

import ctypes as c
import errno
import os
import signal
import struct
import sys
import threading


libc = c.CDLL(None, use_errno=True)
first, second = signal.SIGUSR1, signal.SIGUSR2
signal.pthread_sigmask(signal.SIG_BLOCK, {first, second})


def install(fd, member):
    mask = c.c_ulong(1 << (member - 1))
    result = libc.syscall(289, fd, c.byref(mask), 8, os.O_NONBLOCK)
    assert result >= 0, c.get_errno()
    return result


def absent(operation, *args):
    try:
        operation(*args)
    except BlockingIOError as error:
        assert error.errno == errno.EAGAIN
    else:
        raise AssertionError("unexpected signal record")


def consume(record, member):
    assert len(record) == 128
    assert struct.unpack_from("I", record)[0] == member
    assert struct.unpack_from("II", record, 12) == (os.getpid(), os.getuid())


fd = install(-1, first)
alias = os.dup(fd)
buffers = (bytearray(b"!" * 128), bytearray(b"?" * 256))
for _ in range(int(sys.argv[1])):
    absent(os.read, fd, 128)
    absent(os.readv, alias, buffers)
assert buffers == (b"!" * 128, b"?" * 256)

# Very short buffers and invalid user ranges precede nonblocking status.
assert libc.syscall(0, fd, 0, 127) == -1 and c.get_errno() == errno.EINVAL
assert libc.syscall(0, fd, c.c_ulong(-1), 128) == -1 and c.get_errno() == errno.EFAULT
invalid = (c.c_ulong * 4)(-1, 0, 0, 128)
assert libc.syscall(19, fd, invalid, 2) == -1 and c.get_errno() == errno.EFAULT

# Updating a duplicate changes both masks. No peek consumes a private
# signal outside the old selection or drops its original sender.
signal.pthread_kill(threading.get_ident(), second)
absent(os.readv, fd, buffers)
assert second in signal.sigpending()
assert install(alias, second) == alias
consume(os.read(fd, 128), second)
assert second not in signal.sigpending()

os.kill(os.getpid(), second)
assert os.readv(alias, buffers) == 128
consume(buffers[0], second)
assert buffers[1] == b"?" * 256
absent(os.read, fd, 256)

# A blocking read remains a real wait and another thread can satisfy it.
os.set_blocking(alias, True)
thread = threading.Thread(target=os.kill, args=(os.getpid(), second))
thread.start()
consume(os.read(fd, 128), second)
thread.join()
assert not signal.sigpending().intersection({first, second})
os.close(alias)
os.close(fd)
