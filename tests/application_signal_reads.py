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


def short(fd, pieces):
    fields = (c.c_ulong * (len(pieces) * 2))(*[v for n in pieces for v in (0, n)])
    assert libc.syscall(19, fd, fields, len(pieces)) == -1 and c.get_errno() == errno.EINVAL


fd = install(-1, first)
alias = os.dup(fd)
buffers = (bytearray(b"!" * 128), bytearray(b"?" * 256))
fragments = [bytearray(b"#" * n) for n in (0, 1, 63, 0, 64, 0)]
zeros = (c.c_ulong * 4)()
for _ in range(int(sys.argv[1])):
    absent(os.read, fd, 128)
    absent(os.readv, alias, buffers)
    absent(os.readv, alias, fragments)
    short(fd, [0, 63, 64, 0])
    assert libc.syscall(19, alias, zeros, 2) == 0
assert b"".join(fragments) == b"#" * 128
assert buffers == (b"!" * 128, b"?" * 256)

# Very short buffers and invalid user ranges precede nonblocking status.
assert libc.syscall(0, fd, 0, 127) == -1 and c.get_errno() == errno.EINVAL
assert libc.syscall(0, fd, c.c_ulong(-1), 128) == -1 and c.get_errno() == errno.EFAULT
invalid = (c.c_ulong * 4)(-1, 0, 0, 128)
assert libc.syscall(19, fd, invalid, 2) == -1 and c.get_errno() == errno.EFAULT

trailing = (c.c_ulong * 4)(0, 128, -1, 0)
assert libc.syscall(19, fd, trailing, 2) == -1 and c.get_errno() == errno.EFAULT

# Updating a duplicate changes both masks. No peek consumes a private
# signal outside the old selection or drops its original sender.
signal.pthread_kill(threading.get_ident(), second)
os.kill(os.getpid(), second)
for _ in range(int(sys.argv[1]) + 1):
    absent(os.readv, fd, buffers)
    absent(os.read, alias, 128)
assert second in signal.sigpending()
assert install(alias, second) == alias
short(fd, [32, 32, 32, 31])
assert libc.syscall(19, alias, zeros, 2) == 0 and second in signal.sigpending()
assert os.readv(fd, fragments) == 128
consume(b"".join(fragments), second)
assert second in signal.sigpending()
assert install(fd, first) == fd
for _ in range(int(sys.argv[1]) + 1):
    absent(os.readv, alias, fragments)
assert second in signal.sigpending()
assert install(alias, second) == alias
assert os.readv(alias, buffers) == 128
consume(buffers[0], second)
assert second not in signal.sigpending()
assert buffers[1] == b"?" * 256
absent(os.read, fd, 256)

# A blocking read remains a real wait and another thread can satisfy it.
os.set_blocking(alias, True)
short(fd, [8, 64, 0])
thread = threading.Thread(target=os.kill, args=(os.getpid(), second))
thread.start()
consume(os.read(fd, 128), second)
thread.join()
assert not signal.sigpending().intersection({first, second})
os.close(alias)
os.close(fd)
