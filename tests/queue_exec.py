"""Exercise mq_notify across a successful and failed exec in a private IPC namespace."""
import ctypes as c
import errno
import os
import signal
import struct
import sys

if len(sys.argv) == 1:
    os.execvp("unshare", ["unshare", "--user", "--map-root-user", "--ipc", "--pid", "--fork",
                          "--mount-proc", sys.executable, "-ISB", __file__, "probe"])

lib = c.CDLL(None, use_errno=True)
sig = signal.SIGUSR1
signal.pthread_sigmask(signal.SIG_BLOCK, [sig])
event = struct.pack("=Qii48x", 77, sig, 0)
none = struct.pack("=Qii48x", 0, 0, 1)
queues = []
for i in range(5):
    name = f"/exec{i}".encode()
    attr = (c.c_long * 8)(0, 2, 16)
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL
    if i == 2 and sys.argv[-1] != "checkpoint":
        # With explicit O_CLOEXEC, fdinfo still reports this flag after
        # F_SETFD clears the descriptor bit. Exercise it on both exec
        # paths. Checkpoint rejects such ambiguous open descriptions.
        flags |= os.O_CLOEXEC
    fd = lib.mq_open(name, flags, 0o600, attr)
    assert fd >= 0, c.get_errno()
    os.set_inheritable(fd, True)
    queues.append(str(fd))
    if i in (1, 2):
        alias = os.dup(fd)
        os.set_inheritable(alias, i == 2)
    if i == 3:
        other = lib.mq_open(name, os.O_RDONLY)
        assert other >= 0 and not os.get_inheritable(other)
    assert lib.mq_unlink(name) == 0
    assert lib.syscall(244, fd, none if i == 4 else event) == 0, c.get_errno()
try:
    os.execv("/no-such-image", ["missing"])
except FileNotFoundError:
    pass
for fd in map(int, queues):
    assert lib.syscall(244, fd, none) == -1 and c.get_errno() == errno.EBUSY
assert lib.mq_send(int(queues[0]), b'a', 1, 0) == 0
assert signal.sigtimedwait([sig], 1).si_signo == sig
assert lib.mq_receive(int(queues[0]), c.create_string_buffer(16), 16, None) == 1
assert lib.syscall(244, int(queues[0]), event) == 0

after = r"""
import ctypes as c, errno, os, signal, struct, sys
signal.signal(signal.SIGINT, signal.SIG_DFL)
lib = c.CDLL(None, use_errno=True)
sig = signal.SIGUSR1
none = struct.pack("=Qii48x", 0, 0, 1)
for i, arg in enumerate(sys.argv[2:]):
    fd = int(arg)
    result = lib.syscall(244, fd, none)
    if i in (1, 3):
        assert result == 0, (i, result, c.get_errno())
    else:
        assert result == -1 and c.get_errno() == errno.EBUSY, (i, result, c.get_errno())
if sys.argv[1] == "checkpoint":
    os.write(1, b"ready\n")
    assert os.read(0, 1) == b"r"
for arg in sys.argv[2:]:
    fd = int(arg)
    assert lib.syscall(244, fd, none) == -1 and c.get_errno() == errno.EBUSY
    assert lib.mq_send(fd, b'b', 1, 0) == 0
    assert lib.syscall(244, fd, none) == 0
    assert lib.syscall(244, fd, None) == 0
assert signal.sigtimedwait([sig], 0.01) is None
print("queue exec passed")
"""
args = [sys.executable, "-ISB", "-c", after, sys.argv[-1], *queues]
if sys.argv[-1] == "thread":
    import threading
    executable = os.open(sys.executable, os.O_RDONLY)
    worker = threading.Thread(target=os.execve, args=(executable, args, os.environ))
    worker.start()
    worker.join()
    raise AssertionError("execveat returned")
os.execv(sys.executable, args)
