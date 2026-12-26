"""Ordinary files sharing slot numbers with guest FUSE and network handles."""
import ctypes
import errno
import fcntl
import mmap
import os
import resource
import socket
import sys

slot = 20
if "low" not in sys.argv[1:] and resource.getrlimit(resource.RLIMIT_NOFILE)[0] > 520:
    slot = 520
lib = ctypes.CDLL(None, use_errno=True)
lib.syscall.restype = ctypes.c_long
for fd in (os.memfd_create("offsets", os.MFD_ALLOW_SEALING),
           os.open("/tmp/current", os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)):
    os.dup2(fd, slot)
    data = bytes(range(256)) * 32
    for n in range(8):
        assert os.write(slot, data) == len(data)
        assert os.lseek(fd, 0, 1) == (n + 1) * len(data)
    assert os.write(slot, b"") == 0
    os.lseek(fd, 0, 0)
    assert os.read(slot, 0) == b""
    assert os.read(slot, 65536) == data * 8
    assert os.read(slot, 3) == b""
    fcntl.fcntl(fd, fcntl.F_SETFL, os.O_APPEND)
    os.lseek(slot, 0, 0)
    assert os.write(slot, b"abc") == 3
    assert os.lseek(fd, 0, 1) == 65539
    os.lseek(fd, -4, 2)
    assert os.read(slot, 50) == b"\xffabc"
    assert os.lseek(fd, 0, 1) == 65539
    fcntl.fcntl(fd, fcntl.F_SETFL, 0)
    # A partially inaccessible buffer must advance by the completed prefix.
    with mmap.mmap(-1, 8192, flags=mmap.MAP_PRIVATE) as area:
        ptr = ctypes.addressof(ctypes.c_char.from_buffer(area))
        assert lib.mprotect(ctypes.c_void_p(ptr + 4096), 4096, 0) == 0
        for nr in (0, 1):
            os.lseek(fd, 0, 0)
            assert lib.syscall(nr, slot, ctypes.c_void_p(ptr), 8192) == 4096
            assert os.lseek(fd, 0, 1) == 4096
            assert area[:4096] == data[:4096]
            assert lib.syscall(nr, slot, ctypes.c_void_p(ptr + 4096), 4) == -1
            assert ctypes.get_errno() == errno.EFAULT
            assert os.lseek(fd, 0, 1) == 4096
        assert lib.mprotect(ctypes.c_void_p(ptr + 4096), 4096, 3) == 0
    os.close(fd)
    os.close(slot)

# A pipe writer must be gone by the time its only reader checks EOF.
reader, writer = os.pipe2(os.O_NONBLOCK)
os.dup2(writer, slot)
os.close(writer)
assert os.write(slot, b"ready") == 5
os.dup2(reader, slot)
assert os.read(slot, 16) == b"ready"
assert os.read(reader, 1) == b""
os.close(reader)
client, peer = socket.socketpair()
with client:
    os.dup2(client.fileno(), slot)
    peer.close()
    assert os.read(slot, 1) == b""
os.close(slot)
print("scalar offsets passed")
