"""Exercise one-shot queue notifications inside a private IPC namespace."""
import ctypes as c
import errno
import os
import resource
import select
import signal
import struct
import sys
import time


lib = c.CDLL(None, use_errno=True)
Attr = c.c_long * 8
name = b"/bvisor-notices"
create = os.O_CREAT | os.O_EXCL | os.O_RDWR
queue = lib.mq_open(name, create, 0o600, Attr(0, 2, 16))
assert queue >= 0, c.get_errno()
other = lib.mq_open(name, os.O_RDONLY)
assert other >= 0 and lib.mq_unlink(name) == 0
alias = os.dup(queue)
signo = signal.SIGUSR1
signal.pthread_sigmask(signal.SIG_BLOCK, [signo])
value = 0x8877665544332211
none = struct.pack("=Qii48x", 0, -1, 1)
event = struct.pack("=Qii48x", value, signo, 0)
buffer = c.create_string_buffer(16)


def notify(fd, packet, error=0):
    c.set_errno(0)
    result = lib.syscall(244, fd, packet)
    assert result == (-1 if error else 0) and c.get_errno() == error, (fd, packet, result, c.get_errno(), error)


def send():
    assert lib.mq_send(alias, b"m", 1, 0) == 0, c.get_errno()


def receive():
    assert lib.mq_receive(queue, buffer, 16, None) == 1 and buffer.raw[:1] == b"m", c.get_errno()


def delivered(pid):
    info = c.create_string_buffer(128)
    mask = c.c_uint64(1 << (signo - 1))
    assert lib.syscall(128, c.byref(mask), info, struct.pack("=qq", 2, 0), 8) == signo, c.get_errno()
    # The confined supervisor is in the ancestor PID namespace. Linux
    # reports zero there. A direct Linux control has a visible sender.
    visible = 0 if sys.argv[-1] == "enabled" else pid
    assert struct.unpack_from("=iii4xIIQ", info) == (signo, 0, -3, visible, os.getuid(), value), info.raw


def absent():
    assert signal.sigtimedwait([signo], 0) is None


def join(child):
    assert os.waitpid(child, 0) == (child, 0)


if sys.argv[-1] == "disabled":
    notify(queue, event, errno.EPERM)
    print("Queue notifications unavailable")
    sys.exit()

notify(queue, None)
notify(-1, event, errno.EBADF)
notify(queue, c.c_void_p(1), errno.EFAULT)
notify(queue, struct.pack("=Qii48x", 0, 65, 0), errno.EINVAL)
notify(queue, struct.pack("=Qii48x", 0, signo, 4), errno.EINVAL)
if sys.argv[-1] == "enabled":
    notify(queue, struct.pack("=Qii48x", 0, 0, 2), errno.EPERM)
notify(other, none)
notify(alias, event, errno.EBUSY)
replacement = lib.mq_open(name, create, 0o600, Attr(0, 1, 16))
assert replacement >= 0 and lib.mq_unlink(name) == 0
notify(replacement, none)
os.close(replacement)
notify(alias, event, errno.EBUSY)
child = os.fork()
if child == 0:
    notify(queue, None)
    notify(alias, event, errno.EBUSY)
    os.close(queue)
    os._exit(0)
join(child)
notify(alias, none, errno.EBUSY)
send()
absent()
# A registration on a nonempty queue waits for the next empty edge.
notify(queue, event)
send()
absent()
receive()
receive()
child = os.fork()
if child == 0:
    send()
    os._exit(0)
join(child)
delivered(child)
receive()
send()
receive()
absent()

# A blocked signal can be consumed through signalfd without running
# a signal handler. Check its complete 64-bit sigval and source fields.
mask = c.c_uint64(1 << (signo - 1))
signals = lib.syscall(289, -1, c.byref(mask), 8, os.O_CLOEXEC | os.O_NONBLOCK)
assert signals >= 0, c.get_errno()
notify(other, event)
send()
assert select.select([signals], [], [], 2)[0] == [signals]
data = os.read(signals, 128)
visible = 0 if sys.argv[-1] == "enabled" else os.getpid()
assert struct.unpack_from("=IiiII28xQ", data) == (signo, 0, -3, visible, os.getuid(), value), data
os.close(signals)
receive()
absent()

# A waiting receiver takes the message directly. The subscription is
# retained and is consumed only on the following independent send.
notify(other, event)
r, w = os.pipe()
child = os.fork()
if child == 0:
    os.close(r)
    os.write(w, b"r")
    receive()
    os._exit(0)
os.close(w)
assert os.read(r, 1) == b"r"
os.close(r)
time.sleep(0.06)
send()
join(child)
absent()
notify(queue, none, errno.EBUSY)
send()
delivered(os.getpid())
receive()

# Registrations end when the owning process closes any descriptor to
# the same queue. Failed replacements and CLOEXEC marks are harmless.
notify(queue, none)
os.close(other)
notify(queue, none)
try:
    os.dup2(-1, alias)
except OSError as exc:
    assert exc.errno == errno.EBADF
else:
    raise AssertionError("invalid dup2 accepted")
notify(queue, event, errno.EBUSY)
os.dup2(queue, alias)
notify(queue, none)
assert lib.syscall(436, alias, alias, 4) == 0
notify(queue, event, errno.EBUSY)
assert lib.syscall(436, alias, alias, 0) == 0
notify(queue, none)
alias = os.dup(queue)
assert lib.syscall(436, alias, alias, 2) == 0
notify(queue, none)
for slot in (513, 1300):
    if resource.getrlimit(resource.RLIMIT_NOFILE)[0] <= slot:
        continue
    os.dup2(queue, slot)
    os.dup2(queue, slot)
    notify(queue, none)
    os.close(slot)
    notify(queue, none)
notify(queue, None)
child = os.fork()
if child == 0:
    notify(queue, event)
    os._exit(0)
join(child)
notify(queue, none)
notify(queue, None)
# Exec closes the original descriptor but leaves this child alive.
ready = os.eventfd(0)
go = os.eventfd(0)
child = os.fork()
if child == 0:
    notify(queue, event)
    os.set_inheritable(ready, True)
    os.set_inheritable(go, True)
    os.execv(sys.executable, [sys.executable, "-ISB", "-c",
             f"import os; os.eventfd_write({ready}, 1); os.eventfd_read({go})"])
assert os.eventfd_read(ready) == 1
notify(queue, none)
os.eventfd_write(go, 1)
join(child)
notify(queue, None)
os.close(ready)
os.close(go)
os.close(queue)

# A blocked sender immediately refills a one-slot queue. The empty
# transition is internal to the receive, so no notification is due.
queue = lib.mq_open(name, create, 0o600, Attr(0, 1, 16))
assert queue >= 0 and lib.mq_unlink(name) == 0
alias = queue
send()
notify(queue, event)
r, w = os.pipe()
child = os.fork()
if child == 0:
    os.close(r)
    os.write(w, b"r")
    send()
    os._exit(0)
os.close(w)
assert os.read(r, 1) == b"r"
os.close(r)
time.sleep(.06)
receive()
join(child)
receive()
absent()
notify(queue, none, errno.EBUSY)
send()
delivered(os.getpid())
receive()
os.close(queue)
print("Queue notifications passed")
