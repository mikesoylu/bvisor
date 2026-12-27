"""SO_PEERCRED ABI and connection identity, also runnable directly on Linux."""
import ctypes
import errno
import os
import socket
import struct
import sys


def peer(sock):
    return struct.unpack("=iII", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))


parent = os.getpid()
ids = os.geteuid(), os.getegid()
expected = struct.pack("=iII", parent, *ids)
lib = ctypes.CDLL(None, use_errno=True)
for kind in (socket.SOCK_STREAM, socket.SOCK_SEQPACKET, socket.SOCK_DGRAM):
    a, b = socket.socketpair(type=kind)
    with a, b, a.dup() as alias:
        assert peer(alias) == (parent, *ids)

with socket.socketpair()[0] as sock:
    # The length returned by Linux is the number copied, unlike getpeername.
    for n in (0, 1, 3, 4, 5, 8, 11, 16):
        out = ctypes.create_string_buffer(b"\xaa" * 16, 16)
        size = ctypes.c_int(n)
        rc = lib.getsockopt(sock.fileno(), 1, 17, out if n else None, ctypes.byref(size))
        assert rc == 0 and size.value == min(12, n)
        assert out.raw == expected[:n] + b"\xaa" * (16 - size.value)
    for n, code in ((-1, errno.EINVAL), (12, errno.EFAULT)):
        size = ctypes.c_int(n)
        rc = lib.getsockopt(sock.fileno(), 1, 17, None, ctypes.byref(size))
        assert rc == -1 and ctypes.get_errno() == code and size.value == n
    if "filtered" in sys.argv:
        # The OCI rule sees the original 64-bit optname before truncation.
        rc = lib.syscall(55, sock.fileno(), 1, ctypes.c_ulong(0x100000011), out, ctypes.byref(size))
        assert rc == -1 and ctypes.get_errno() == errno.EACCES

with socket.socket(socket.AF_UNIX) as listener:
    listener.bind(b"\0runb-peer-" + os.urandom(12))
    listener.listen()
    child = os.fork()
    if not child:
        with socket.socket(socket.AF_UNIX) as client:
            client.connect(listener.getsockname())
            assert peer(client) == (parent, *ids)
            assert client.recv(1) == b"x"
        os._exit(0)
    server, _ = listener.accept()
    with server:
        assert peer(server) == (child, *ids)
        server.sendall(b"x")
        assert os.waitpid(child, 0) == (child, 0)
        # A connection keeps its credentials after peer exit.
        assert peer(server) == (child, *ids)

# A service often inspects the accepted fd, then reaps the client
# before its first credential query. Use accept4 directly to prevent
# Python from inspecting the socket ahead of the requested probe.
for kind in (socket.SOCK_STREAM, socket.SOCK_SEQPACKET):
    for query in (51, socket.SO_TYPE, 39):
        with socket.socket(socket.AF_UNIX, kind) as listener:
            name = b"\0runb-accept-" + os.urandom(12)
            listener.bind(name)
            listener.listen()
            ready, release = os.pipe()
            child = os.fork()
            if not child:
                os.close(release)
                with socket.socket(socket.AF_UNIX, kind) as client:
                    client.connect(name)
                    assert os.read(ready, 1) == b"x"
                os._exit(0)
            os.close(ready)
            fd = lib.accept4(listener.fileno(), None, None, os.O_CLOEXEC)
            assert fd >= 0, ctypes.get_errno()
            if query == 51:
                out = ctypes.create_string_buffer(128)
                size = ctypes.c_int(128)
                assert lib.getsockname(fd, out, ctypes.byref(size)) == 0
                assert out.raw[2:size.value] == name
            else:
                value, size = ctypes.c_int(), ctypes.c_int(4)
                assert lib.getsockopt(fd, 1, query, ctypes.byref(value), ctypes.byref(size)) == 0
                assert value.value == (kind if query == socket.SO_TYPE else socket.AF_UNIX)
            alias = os.dup(fd)
            os.close(fd)
            os.write(release, b"x")
            os.close(release)
            assert os.waitpid(child, 0) == (child, 0)
            with socket.socket(socket.AF_UNIX, kind, 0, fileno=alias) as accepted:
                assert peer(accepted) == (child, *ids)

for family, kind in ((socket.AF_UNIX, socket.SOCK_STREAM), (socket.AF_UNIX, socket.SOCK_SEQPACKET),
                     (socket.AF_UNIX, socket.SOCK_DGRAM), (socket.AF_INET, socket.SOCK_STREAM),
                     (socket.AF_INET, socket.SOCK_DGRAM),
                     (socket.AF_NETLINK, socket.SOCK_RAW)):
    with socket.socket(family, kind) as endpoint:
        assert peer(endpoint) == (0, 0xffffffff, 0xffffffff)
