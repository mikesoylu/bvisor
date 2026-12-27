"""Timeout option aliases on private Internet sockets."""
import errno
import os
import signal
import socket
import struct

level = socket.SOL_SOCKET


def put(sock, key, seconds, micros=0):
    sock.setsockopt(level, key, struct.pack("ll", seconds, micros))


def get(sock, key):
    return struct.unpack("ll", sock.getsockopt(level, key, 16))


def stalled(*_):
    raise AssertionError("immediate operation blocked")


def empty(operation):
    signal.alarm(3)
    try:
        operation()
    except BlockingIOError as error:
        assert error.errno == errno.EAGAIN
    else:
        raise AssertionError("missing EAGAIN")
    finally:
        signal.alarm(0)


def vector(sock):
    parts = [bytearray(1), bytearray(3)]
    n = os.readv(sock.fileno(), parts)
    return b"".join(parts)[:n]


signal.signal(signal.SIGALRM, stalled)
for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
    for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
        with socket.socket(family, kind) as sock, sock.dup() as alias:
            for old, new in ((20, 66), (21, 67)):
                assert get(sock, old) == get(alias, new) == (0, 0)
                put(sock, old, 0, 1)
                rounded = get(alias, new)
                assert rounded == get(sock, old) and rounded > (0, 0)
                assert alias.getsockopt(level, old, 9) == struct.pack("ll", *rounded)[:9]
                put(alias, new, 2)
                assert get(sock, old) == (2, 0)
                for micros in (-1, 1000000):
                    try:
                        put(sock, old, 0, micros)
                    except OSError as exc:
                        assert exc.errno == errno.EDOM, exc
                    else:
                        raise AssertionError("invalid microseconds accepted")
                    assert get(alias, new) == (2, 0)
                put(sock, old, -1)
                assert get(sock, old) == get(alias, new) == (0, 0)
            sock.bind((host, 0))
            if kind == socket.SOCK_DGRAM:
                empty(lambda: sock.recvfrom(4))
                with socket.socket(family, kind) as peer:
                    peer.sendto(b"ok", sock.getsockname())
                    assert alias.recvmsg(2)[0] == b"ok"
                empty(lambda: alias.recvmsg(2))
                continue
            sock.listen()
            empty(sock.accept)
            put(sock, 21, 4)
            put(alias, 67, 3)
            with socket.socket(family, kind) as client:
                client.connect(sock.getsockname())
                put(sock, 66, 2)
                put(sock, 21, 1)
                with sock.accept()[0] as child:
                    assert get(child, 21) == (3, 0)
                    assert get(child, 66) == (0, 0)
                    assert get(sock, 20) == (2, 0) and get(alias, 67) == (1, 0)
                    empty(lambda: child.recvmsg(4))
                    child.setsockopt(level, socket.SO_RCVLOWAT, 3)
                    for read in (
                        lambda: os.read(child.fileno(), 4),
                        lambda: vector(child),
                        lambda: child.recv(4),
                        lambda: child.recv(4, socket.MSG_WAITALL),
                        lambda: child.recvmsg(4, 0, socket.MSG_WAITALL)[0],
                    ):
                        client.sendall(b"ab")
                        signal.alarm(3)
                        try:
                            assert child.recv(4, socket.MSG_WAITALL | socket.MSG_PEEK) == b"ab"
                            assert read() == b"ab"
                        finally:
                            signal.alarm(0)
                        empty(read)
                    put(child, 20, 0)
                    assert get(child, 66) == (0, 0)

print("IP timeouts passed")
