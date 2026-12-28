"""Live, seekable queue registration records in a private mqueue mount."""
import ctypes as c
import errno
import fcntl
import os
import signal
import struct
import sys


lib = c.CDLL(None, use_errno=True)
name = b"/registrations"
path = "/dev/mqueue/registrations"
signo = signal.SIGUSR1
signal.pthread_sigmask(signal.SIG_BLOCK, [signo])


def create():
    fd = lib.mq_open(name, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600, (c.c_long * 8)(0, 2, 16))
    assert fd >= 0, c.get_errno()
    return fd


def notify(fd, kind, sig, error=0):
    event = struct.pack("=Qii48x", 0, sig, kind)
    result = lib.syscall(244, fd, event)
    assert result == (-1 if error else 0) and (not error or c.get_errno() == error), (result, c.get_errno())


def record(size, kind, sig, owner):
    return b"QSIZE:%-10d NOTIFY:%-5d SIGNO:%-5d NOTIFY_PID:%-6d\n" % (size, kind, sig, owner)


queue = create()
assert lib.mq_send(queue, b"sample", 6, 1) == 0
notify(queue, 0, signo)
reader = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
assert os.fstat(reader).st_ino == os.fstat(queue).st_ino
assert not os.get_blocking(reader) and not os.get_inheritable(reader)
alias = os.dup(reader)
alias2 = fcntl.fcntl(alias, fcntl.F_DUPFD_CLOEXEC, 4)
if sys.argv[1:] == ["dispatch"]:
    assert queue < 512 and (reader, alias, alias2) == (512, 513, 514), (queue, reader, alias, alias2)
directory = os.open("/dev/mqueue", os.O_RDONLY | os.O_DIRECTORY)
other = os.open("registrations", os.O_RDONLY, dir_fd=directory)
os.close(directory)
expected = record(6, 0, signo, os.getpid())
first = os.read(reader, 11)
assert first == expected[:11]
left, right = bytearray(17), bytearray(100)
n = os.readv(alias, (left, right))
assert n == len(expected) - 11 and first + (left + right)[:n] == expected, (n, left, right)
assert os.read(alias2, 1024) == b""
assert os.pread(alias, 100, 3) == expected[3:]
assert os.preadv(alias2, [left, right], 0) == len(expected)
assert (left + right)[:len(expected)] == expected
assert os.lseek(reader, 0, os.SEEK_CUR) == len(expected)
assert os.read(other, 8192) == expected
assert os.pread(queue, 80, 0) == expected
if sys.argv[1:] == ["dispatch"]:
    saved = os.dup(0)
    os.dup2(queue, 0)
    assert os.read(0, 4096) == expected and os.read(0, 4096) == b""
    assert os.lseek(queue, 0, os.SEEK_SET) == 0
    fixed = os.dup2(queue, 640, inheritable=False)
    assert fixed == 640 and os.read(fixed, 80) == expected
    assert os.lseek(queue, 0, os.SEEK_CUR) == len(expected)
assert lib.mq_receive(queue, c.create_string_buffer(16), 16, None) == 6
assert os.lseek(alias2, 0, os.SEEK_SET) == 0
assert os.read(alias2, 100) == record(0, 0, signo, os.getpid())
assert lib.mq_send(queue, b"a", 1, 1) == 0
assert signal.sigtimedwait([signo], 2).si_code == -3
assert os.pread(other, 80, 0) == record(1, 0, 0, 0)
if sys.argv[1:] == ["dispatch"]:
    os.dup2(saved, 0)
    os.close(saved)
    os.close(fixed)

# SIGEV_SIGNAL with signo 0 and SIGEV_NONE differ in the visible type.
notify(queue, 0, 0)
assert os.pread(alias, 80, 0) == record(1, 0, 0, os.getpid())
os.close(alias)
notify(queue, 1, 0)
assert os.lseek(reader, 0, 0) == 0
assert os.read(reader, 80) == record(1, 1, 0, os.getpid())
assert lib.mq_unlink(name) == 0
new = create()
assert os.fstat(reader).st_ino != os.fstat(new).st_ino
notify(new, 0, signo)
new_reader = os.open(path, os.O_RDONLY)
assert os.read(new_reader, 80) == record(0, 0, signo, os.getpid())
assert os.pread(other, 80, 0) == record(1, 1, 0, os.getpid())
os.close(reader)
notify(new, 1, 0, errno.EBUSY)
os.close(new_reader)
notify(new, 1, 0)
assert lib.mq_unlink(name) == 0
for fd in (queue, alias2, other, new):
    os.close(fd)
print("Queue metadata passed")
