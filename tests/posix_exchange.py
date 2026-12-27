"""Ready POSIX queue transfers, explicit listener entry and signal interruption."""

import ctypes as c
import errno
import os
import signal
import struct
import sys


lib = c.CDLL(None, use_errno=True)
Attr = c.c_long * 8
Stamp = c.c_long * 2
marker = 0x52424D51
policy = "policy" in sys.argv
traced = "traced" in sys.argv
data = c.create_string_buffer(16)
rank = c.c_uint()
name = b"/bvisor-exchange"
fd = lib.mq_open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600, Attr(0, 1, 16))
assert fd >= 0 and lib.mq_unlink(name) == 0, c.get_errno()
alias = os.dup(fd)


def send(body, last=0, timeout=None):
    return lib.syscall(242, alias, body, len(body), 11, timeout, c.c_ulong(last))


def receive(last=0, timeout=None):
    return lib.syscall(243, fd, data, len(data), c.byref(rank), timeout, c.c_ulong(last))


def error(expected, rc):
    assert rc == -1 and c.get_errno() == expected, (expected, rc, c.get_errno())


# The profile denies only the explicit selector. A wait with ordinary
# arguments must preserve those arguments through a filter recheck.
for tag in (0, marker, (1 << 48) | marker):
    if policy and tag == marker:
        error(errno.EACCES, send(b"denied", tag))
        error(errno.EACCES, receive(tag))
        continue
    assert send(b"hello", tag) == 0, c.get_errno()
    error(errno.ETIMEDOUT, send(b"full", tag, Stamp()))
    assert receive(tag) == 5 and data.raw[:5] == b"hello" and rank.value == 11
    error(errno.ETIMEDOUT, receive(tag, Stamp()))

# A bad destination consumes exactly one message, even if priority
# was already copied. A failed send must not create a message.
assert send(b"lost") == 0
error(errno.EFAULT, lib.syscall(243, alias, c.c_void_p(1), 16, c.byref(rank), None, 0))
error(errno.EFAULT, lib.syscall(242, fd, c.c_void_p(1), 1, 0, None, 0))
error(errno.ETIMEDOUT, receive(timeout=Stamp()))

# Both directions of a genuine wait must remain interruptible.
def alarm(*_):
    pass


signal.signal(signal.SIGALRM, alarm)
signal.siginterrupt(signal.SIGALRM, True)
for full in (False, True):
    if full:
        assert send(b"before") == 0
    signal.setitimer(signal.ITIMER_REAL, 0.025, 0.025)
    try:
        error(errno.EINTR, send(b"after") if full else receive())
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    if full:
        assert receive() == 6 and data.raw[:6] == b"before"

assert lib.mq_setattr(fd, Attr(os.O_NONBLOCK), None) == 0
registered = "registered" in sys.argv
if registered:
    # A different queue can retain a notification throughout all the
    # transfers. It must not force an unrelated caller onto the listener.
    held = lib.mq_open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600, Attr(0, 1, 16))
    assert held >= 0 and lib.mq_unlink(name) == 0
    silent = struct.pack("=Qii48x", 0, -1, 1)
    assert lib.syscall(244, held, silent) == 0
    # Notify the sender itself on every empty-to-nonempty edge. The
    # received signal cannot make a committed post run again.
    seen = []
    signal.signal(signal.SIGUSR1, lambda sig, frame: seen.append(sig))
    signal.siginterrupt(signal.SIGUSR1, False)
    event = struct.pack("=Qii48x", 41, signal.SIGUSR1, 0)
    for i in range(16):
        assert lib.syscall(244, fd, event) == 0, c.get_errno()
        assert send(b"once") == 0, (i, c.get_errno())
        assert receive() == 4 and data.raw[:4] == b"once"
        error(errno.EAGAIN, receive())
    assert len(seen) == 16, seen
signal.siginterrupt(signal.SIGALRM, False)
if traced and not policy:
    signal.setitimer(signal.ITIMER_REAL, 0.001, 0.001)
try:
    for i in range(int(sys.argv[1])):
        payload = i.to_bytes(8, "little")
        assert send(payload) == 0, (i, c.get_errno())
        assert receive() == 8, (i, c.get_errno())
        assert data.raw[:8] == payload and rank.value == 11
finally:
    signal.setitimer(signal.ITIMER_REAL, 0)
error(errno.EAGAIN, receive())
if registered:
    error(errno.EBUSY, lib.syscall(244, held, silent))
    os.close(held)
os.close(alias)
os.close(fd)
