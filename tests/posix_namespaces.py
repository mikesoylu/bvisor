"""Cross-namespace queue arrivals, unrelated cancellation and owner exit."""
import ctypes as c
import errno
import os
import signal
import struct
import sys

lib = c.CDLL(None, use_errno=True)
name = b"/bvisor-cross-namespace"
signo = signal.SIGUSR1
signal.pthread_sigmask(signal.SIG_BLOCK, [signo])
value = 0xAABBCCDDEEFF1122
none = struct.pack("=Qii48x", 0, 0, 1)
event = struct.pack("=Qii48x", value, signo, 0)


def arm(packet, error=0):
    c.set_errno(0)
    result = lib.syscall(244, fd, packet)
    assert result == (-1 if error else 0) and c.get_errno() == error, (result, c.get_errno(), error)


def metadata(expected):
    value = os.pread(fd, 80, 0)
    pid = int(value.split(b"NOTIFY_PID:")[1])
    assert value == b"QSIZE:0          NOTIFY:0     SIGNO:%-5d NOTIFY_PID:%-6d\n" % (signo, pid)
    if expected is None:
        assert pid > 1 and pid != os.getpid(), (pid, os.getpid())
    else:
        assert pid == expected, (pid, expected)
    # preadv2 uses a synchronous transfer stop. A forked reader can
    # lack a direct listener association and still needs its own view.
    out = bytearray(80)
    count = os.preadv(fd, [out], 0, 1)
    assert out[:count] == value, (out, value)


if sys.argv[-1] == "register":
    attr = (c.c_long * 8)(0, 2, 16)
    fd = lib.mq_open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600, attr)
    assert fd >= 0, c.get_errno()
    arm(none)
    arm(event, errno.EBUSY)
    alias = os.dup(fd)
    os.close(alias)
    arm(event)
    owner = os.getpid()
    metadata(owner)
    child = os.fork()
    if not child:
        metadata(owner)
        os._exit(0)
    assert os.waitpid(child, 0) == (child, 0)
    print("armed", flush=True)
    mask = c.c_uint64(1 << (signo - 1))
    info = c.create_string_buffer(128)
    assert lib.syscall(128, c.byref(mask), info, struct.pack("=qq", 6, 0), 8) == signo, c.get_errno()
    assert struct.unpack_from("=iii4xIIQ", info) == (signo, 0, -3, 0, os.getuid(), value)
    data = c.create_string_buffer(16)
    assert lib.mq_receive(fd, data, len(data), None) == 1 and data.raw[0] == 122
    arm(none)
    # The next process should be able to register immediately after exit.
elif sys.argv[-1] in ("send", "send-inner"):
    fd = lib.mq_open(name, os.O_RDWR)
    assert fd >= 0, c.get_errno()
    arm(None)
    arm(none, errno.EBUSY)
    metadata(0 if sys.argv[-1] == "send-inner" else None)
    assert lib.mq_send(fd, b"z", 1, 1) == 0
else:
    fd = lib.mq_open(name, os.O_RDONLY)
    assert fd >= 0 and lib.mq_unlink(name) == 0
    arm(none)
    arm(None)
    assert lib.mq_close(fd) == 0
