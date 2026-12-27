"""Internet socket state follows the open description and the handshake."""
import ctypes as c
import errno
import os
import socket as s
import struct

lib = c.CDLL(None, use_errno=True)
L, KEEP, LINGER, SEND, CRED = s.SOL_SOCKET, s.SO_KEEPALIVE, s.SO_LINGER, s.SO_SNDLOWAT, s.SO_PASSCRED


def change(sock, on, seconds):
    sock.setsockopt(L, LINGER, struct.pack("ii", on, seconds))


def state(sock):
    return (sock.getsockopt(L, KEEP), struct.unpack("ii", sock.getsockopt(L, LINGER, 8)),
            sock.getsockopt(L, CRED), sock.getsockopt(L, SEND))


def invalid(sock, key, payload, size, expected):
    c.set_errno(0)
    result = lib.setsockopt(sock.fileno(), L, key, payload, size)
    assert result == -1 and c.get_errno() == expected, (result, c.get_errno(), key, size)


def exercise(sock):
    with sock.dup() as alias:
        assert state(alias) == (0, (0, 0), 0, 1)
        sock.setsockopt(L, KEEP, -5)
        change(alias, -1, 18)
        sock.setsockopt(L, CRED, 1)
        assert state(sock) == (1, (1, 18), 1, 1)
        change(sock, 0, 35)
        old = (1, (0, 18), 1, 1)
        assert state(alias) == old
        for key, value in ((LINGER, struct.pack("ii", 0, 18)), (KEEP, struct.pack("i", 1)),
                           (SEND, struct.pack("i", 1))):
            for size in (0, 1, 3, 4, 5, 8, 12):
                buf = c.create_string_buffer(b"X" * 16, 16)
                length = c.c_uint(size)
                assert lib.getsockopt(alias.fileno(), L, key, buf, c.byref(length)) == 0
                n = min(size, len(value))
                assert length.value == n and buf.raw == value[:n] + b"X" * (16 - n)
            invalid(alias, key, None, 1, errno.EINVAL)
            invalid(sock, key, None, 4, errno.EFAULT)
        invalid(sock, SEND, b"abcd", 4, errno.ENOPROTOOPT)
        invalid(sock, LINGER, b"abcdefg", 7, errno.EINVAL)
        invalid(sock, LINGER, None, 8, errno.EFAULT)
        assert state(alias) == old
        change(sock, 1, -1)
        sentinel = state(alias)[1]
        assert sentinel[0] == 1
        change(alias, 1, -55)
        assert state(sock)[1] == sentinel
        change(alias, 1, 26)
        change(alias, 0, 0)
        pid = os.fork()
        if not pid:
            assert state(sock) == (1, (0, 26), 1, 1)
            change(alias, 1, 7)
            os._exit(0)
        assert os.waitpid(pid, 0)[1] == 0
        assert state(sock) == (1, (1, 7), 1, 1)


for family, addr in ((s.AF_INET, "127.0.0.1"), (s.AF_INET6, "::1")):
    with s.socket(family, s.SOCK_DGRAM) as datagram:
        exercise(datagram)
    with s.socket(family) as listener, s.socket(family) as client:
        exercise(listener)
        listener.bind((addr, 0))
        listener.listen()
        client.connect(listener.getsockname())
        # A later change must affect only the next handshake.
        listener.setsockopt(L, KEEP, 0)
        change(listener, 0, 20)
        with listener.accept()[0] as child:
            assert state(child) == (1, (1, 7), 0, 1), state(child)
            assert state(listener) == (0, (0, 7), 1, 1)
            assert state(client) == (0, (0, 0), 0, 1)
            client.sendall(b"abc")
            assert child.recvmsg(3, 128)[:2] == (b"abc", [])
        with s.create_connection(listener.getsockname()[:2]) as second, listener.accept()[0] as accepted:
            assert state(accepted) == (0, (0, 7), 0, 1), state(accepted)
print("IP socket policy passed")
