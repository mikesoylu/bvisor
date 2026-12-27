"""Zero-timeout poll arrays, including a fault after a successful copyout."""
import ctypes as c
import errno
import fcntl
import mmap
import os
import resource
import select
import signal
import struct
import sys
import time

nr = int(sys.argv[1])
assert nr in (7, 271)
libc = c.CDLL(None, use_errno=True)
IN, OUT, HUP, BAD = select.POLLIN, select.POLLOUT, select.POLLHUP, select.POLLNVAL


class Slot(c.Structure):
    _fields_ = [('fd', c.c_int), ('events', c.c_ushort), ('revents', c.c_ushort)]


def check(*items):
    rows = (Slot * len(items))(*(Slot(fd, mask, 0xbeef) for fd, mask, _ in items))
    timeout = (c.c_long * 2)()
    rc = libc.syscall(nr, rows, len(rows), timeout if nr == 271 else 0, 0, 8)
    actual = [(v.fd, v.events, v.revents) for v in rows]
    assert actual == list(items), (nr, actual, items)
    assert rc == sum(bool(v) for _, _, v in items), (nr, rc, c.get_errno())
    assert list(timeout) == [0, 0]


reader, writer = os.pipe()
counter = os.eventfd(0, os.EFD_NONBLOCK)
alias = fcntl.fcntl(counter, fcntl.F_DUPFD_CLOEXEC, 520)
timer = os.timerfd_create(time.CLOCK_MONOTONIC, flags=os.TFD_NONBLOCK)
path = os.open('/tmp', os.O_PATH)
file = os.memfd_create('ready')
closed = os.dup(file)
os.close(closed)
check((reader, IN, 0), (writer, OUT, OUT), (counter, IN | OUT, OUT),
      (timer, IN, 0), (path, IN, BAD), (closed, 0, BAD), (-1, 0xffff, 0),
      (file, 0xffff, 0x145), (file, 0, 0), (alias, OUT, OUT))
os.eventfd_write(counter, 3)
os.write(writer, b'z')
os.close(writer)
check((counter, IN, IN), (alias, IN | OUT, IN | OUT), (alias, 0, 0),
      (reader, 0, HUP), (reader, IN, IN | HUP))
assert os.eventfd_read(alias) == 3 and os.read(reader, 1) == b'z'
check((counter, IN, 0), (reader, IN, HUP))
os.timerfd_settime_ns(timer, initial=1)
assert select.select([timer], [], [], 2)[0] == [timer]
check((timer, IN, IN), (timer, OUT, 0))
assert os.read(timer, 8) == struct.pack('Q', 1)
check((timer, IN, 0))

# The second descriptor's output field is read-only. Linux has already
# stored the first revents, including on a later EFAULT.
page = mmap.PAGESIZE
with mmap.mmap(-1, 2 * page, flags=mmap.MAP_PRIVATE) as mem:
    addr = c.addressof(c.c_char.from_buffer(mem))
    mem[page-8:page+8] = struct.pack('iHHiHH', counter, OUT, 42, alias, IN, 42)
    assert libc.mprotect(c.c_void_p(addr + page), page, mmap.PROT_READ) == 0
    timeout = (c.c_long * 2)()
    rc = libc.syscall(nr, c.c_void_p(addr + page - 8), 2, timeout if nr == 271 else 0, 0, 8)
    assert rc == -1 and c.get_errno() == errno.EFAULT, (rc, c.get_errno())
    assert struct.unpack('iHHiHH', mem[page-8:page+8]) == (counter, OUT, OUT, alias, IN, 42)

# Signal readiness must follow the caller's queues across aliases and
# selector changes. Polling may never consume the pending signal.
signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGUSR1})
sigset = c.c_ulong(1 << (signal.SIGUSR1 - 1))
sigfd = libc.syscall(289, -1, c.byref(sigset), 8, os.O_NONBLOCK)
assert sigfd >= 0
sigalias = os.dup(sigfd)
check((sigfd, IN, 0), (sigalias, IN, 0))
os.kill(os.getpid(), signal.SIGUSR1)
check((counter, IN, 0), (sigfd, IN, IN), (sigalias, 0xffff, IN))
other = c.c_ulong(1 << (signal.SIGUSR2 - 1))
assert libc.syscall(289, sigalias, c.byref(other), 8, 0) == sigalias
check((sigfd, IN, 0), (sigalias, IN, 0))
assert libc.syscall(289, sigfd, c.byref(sigset), 8, 0) == sigfd
check((sigfd, 0, 0), (sigalias, IN, IN))
assert len(os.read(sigalias, 128)) == 128
check((sigfd, IN, 0))
os.close(sigalias)
signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGUSR1})
for fd in (counter, alias, timer, file, path, reader, sigfd):
    os.close(fd)

# The number of pollfd entries, including ignored ones, must respect
# the current soft limit. A zero timeout must not bypass that check.
rows = (Slot * 12)(*(Slot(-1, 0, 42) for _ in range(12)))
resource.setrlimit(resource.RLIMIT_NOFILE, (10, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))
timeout = (c.c_long * 2)()
assert libc.syscall(nr, rows, len(rows), timeout if nr == 271 else 0, 0, 8) == -1
assert c.get_errno() == errno.EINVAL
assert all(row.revents == 42 for row in rows)
print('file polls passed')
