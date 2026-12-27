"""Repeated SO_PEERGROUPS on fixed connections, aliases and new peers."""
import ctypes as c
import errno
import os
import socket
import struct

lib = c.CDLL(None, use_errno=True)
groups = os.getgroups()
expect = struct.pack(f"={len(groups)}I", *groups)
length = len(expect)


def check(sock):
    value = c.create_string_buffer(b"?" * (length+4), length+4)
    size = c.c_int(length+4)
    rc = lib.syscall(55, sock.fileno(), c.c_ulong(2**32+1), c.c_ulong(2**32+59), value,
                     c.byref(size), c.c_ulong(2**32+3))
    assert rc == 0 and size.value == length and value.raw == expect + b"????", (rc, c.get_errno())


for kind in (socket.SOCK_STREAM, socket.SOCK_SEQPACKET, socket.SOCK_DGRAM):
    left, right = socket.socketpair(type=kind)
    with left, right, left.dup() as alias:
        check(left)
        check(alias)
        # The guest length and destinations still require fresh checks.
        size = c.c_int(-1)
        value = c.create_string_buffer(b"?" * (length+4), length+4)
        assert lib.getsockopt(alias.fileno(), 1, 59, value, c.byref(size)) == -1
        assert c.get_errno() == errno.EINVAL and size.value == -1
        if length:
            size.value = length-1
            assert lib.getsockopt(alias.fileno(), 1, 59, value, c.byref(size)) == -1
            assert c.get_errno() == errno.ERANGE and size.value == length
            assert value.raw == b"?" * (length+4)
        assert lib.getsockopt(left.fileno(), 1, 59, value, None) == -1
        assert c.get_errno() == errno.EFAULT
        check(left)
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as replacement:
            os.dup2(replacement.fileno(), alias.fileno())
            size.value = length+4
            assert lib.getsockopt(alias.fileno(), 1, 59, value, c.byref(size)) == -1
            assert c.get_errno() == errno.ENODATA
            assert size.value == length+4 and value.raw == b"?" * (length+4)
        check(left)
# IP sockets can be backed by an internal transport. A query must never
# return the transport peer's groups.
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as ip:
    size.value = length+4
    assert lib.getsockopt(ip.fileno(), 1, 59, value, c.byref(size)) == -1
    assert c.get_errno() == errno.ENODATA and size.value == length+4
    assert value.raw == b"?" * (length+4)
print(len(groups))
