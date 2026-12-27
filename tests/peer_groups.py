"""Connection-time supplementary group ABI. Also runs directly on Linux."""
import ctypes as c
import errno
import os
import socket
import struct
import sys


lib = c.CDLL(None, use_errno=True)
gids = os.getgroups()
expected = struct.pack(f"={len(gids)}I", *gids)
length = len(expected)
for kind in (socket.SOCK_STREAM, socket.SOCK_SEQPACKET, socket.SOCK_DGRAM):
    a, b = socket.socketpair(type=kind)
    with a, b, a.dup() as alias:
        data = c.create_string_buffer(b"\xaa" * (length + 8), length + 8)
        for n in sorted(set([0, max(0, length - 1), length + 8])):
            size = c.c_int(n)
            result = lib.getsockopt(alias.fileno(), 1, 59, data, c.byref(size))
            assert size.value == length
            if n < length:
                assert result == -1 and c.get_errno() == errno.ERANGE
                assert data.raw == b"\xaa" * (length + 8)
            else:
                assert result == 0 and data.raw == expected + b"\xaa" * 8
        size = c.c_int(-1)
        assert lib.getsockopt(alias.fileno(), 1, 59, data, c.byref(size)) == -1
        assert c.get_errno() == errno.EINVAL and size.value == -1
        size.value = length
        if length:
            assert lib.getsockopt(alias.fileno(), 1, 59, None, c.byref(size)) == -1
            assert c.get_errno() == errno.EFAULT
        assert lib.getsockopt(alias.fileno(), 1, 59, data, None) == -1 and c.get_errno() == errno.EFAULT
        if "filtered" in sys.argv:
            rc = lib.syscall(55, alias.fileno(), 1, c.c_ulong(0x10000003b), data, c.byref(size))
            assert rc == -1 and c.get_errno() == errno.EACCES

for family, kind in ((socket.AF_UNIX, socket.SOCK_STREAM), (socket.AF_UNIX, socket.SOCK_SEQPACKET),
                     (socket.AF_UNIX, socket.SOCK_DGRAM), (socket.AF_INET, socket.SOCK_STREAM),
                     (socket.AF_INET, socket.SOCK_DGRAM),
                     (socket.AF_NETLINK, socket.SOCK_RAW)):
    with socket.socket(family, kind) as endpoint:
        size = c.c_int(4)
        value = c.c_uint(1234)
        rc = lib.getsockopt(endpoint.fileno(), 1, 59, c.byref(value), c.byref(size))
        assert rc == -1 and c.get_errno() == errno.ENODATA, (family, rc, c.get_errno())
        assert size.value == 4 and value.value == 1234
        with endpoint.dup() as alias:
            size.value = -1
            assert lib.getsockopt(alias.fileno(), 1, 59, c.byref(value), c.byref(size)) == -1
            assert c.get_errno() == errno.EINVAL and size.value == -1 and value.value == 1234
            assert lib.getsockopt(alias.fileno(), 1, 59, c.byref(value), None) == -1
            assert c.get_errno() == errno.EFAULT and value.value == 1234
            size.value = 0
            assert lib.getsockopt(alias.fileno(), 1, 59, None, c.byref(size)) == -1
            assert c.get_errno() == errno.ENODATA and size.value == 0

# A bad slot or non-socket fails before the length is read.
r, w = os.pipe()
try:
    for fd, code in ((-1, errno.EBADF), (r, errno.ENOTSOCK)):
        assert lib.getsockopt(fd, 1, 59, None, None) == -1
        assert c.get_errno() == code, (fd, c.get_errno(), code)
finally:
    os.close(r)
    os.close(w)

# Both stream types keep their connection identity when the process
# has been reaped. Query one option while live and the other afterwards.
for kind in (socket.SOCK_STREAM, socket.SOCK_SEQPACKET):
    with socket.socket(socket.AF_UNIX, kind) as listener:
        listener.bind(b"\0peer-group-" + os.urandom(12))
        listener.listen()
        child = os.fork()
        if child == 0:
            with socket.socket(socket.AF_UNIX, kind) as client:
                client.connect(listener.getsockname())
                assert client.recv(1) == b"x"
            os._exit(0)
        server, _ = listener.accept()
        with server, server.dup() as alias:
            identity = struct.pack("=iII", child, os.geteuid(), os.getegid())
            if kind == socket.SOCK_STREAM:
                assert server.getsockopt(1, 17, 12) == identity
            else:
                assert server.getsockopt(1, 59, length + 4) == expected
            server.sendall(b"x")
            assert os.waitpid(child, 0) == (child, 0)
            assert alias.getsockopt(1, 59, length + 4) == expected
            assert alias.getsockopt(1, 17, 12) == identity
            if length:
                size = c.c_int(length - 1)
                data = c.create_string_buffer(b"!" * length, length)
                assert lib.getsockopt(alias.fileno(), 1, 59, data, c.byref(size)) == -1
                assert c.get_errno() == errno.ERANGE and size.value == length and data.raw == b"!" * length
            with socket.socketpair()[0] as replacement:
                os.dup2(replacement.fileno(), alias.fileno())
                assert struct.unpack("=iII", alias.getsockopt(1, 17, 12))[0] == os.getpid()
                assert server.getsockopt(1, 17, 12) == identity

# No credentials are queried before the peer exits. A successful
# getpeername can establish the mapping while it is still connected.
# Also try the first group query while waitable or only after reaping.
# A late query must use the socket's identities without a saved PID.
for kind in (socket.SOCK_STREAM, socket.SOCK_SEQPACKET):
    for stage in ("waitable", "name", "reaped"):
        with socket.socket(socket.AF_UNIX, kind) as listener:
            address = b"\0peer-identity-" + os.urandom(12)
            listener.bind(address)
            listener.listen()
            child = os.fork()
            if child == 0:
                with socket.socket(socket.AF_UNIX, kind) as client:
                    client.connect(address)
                    assert client.recv(1) == b"x"
                os._exit(0)
            source, _ = listener.accept()
            with source, source.dup() as alias:
                if stage == "name":
                    assert source.getpeername() == ""
                source.sendall(b"x")
                event = os.waitid(os.P_PID, child, os.WEXITED | os.WNOWAIT)
                assert event.si_pid == child and event.si_status == 0
                if stage == "waitable":
                    assert source.getsockopt(1, 59, length + 4) == expected
                source.close()
                assert os.waitpid(child, 0) == (child, 0)
                if stage == "reaped" and length:
                    size = c.c_int(length - 1)
                    data = c.create_string_buffer(b"!" * length, length)
                    assert lib.getsockopt(alias.fileno(), 1, 59, data, c.byref(size)) == -1
                    assert c.get_errno() == errno.ERANGE and size.value == length
                    assert data.raw == b"!" * length
                assert alias.getsockopt(1, 59, length + 4) == expected, (kind, stage)
                assert struct.unpack("=iII", alias.getsockopt(1, 17, 12)) == (
                    child, os.geteuid(), os.getegid())
