"""Check IORING_OP_SHUTDOWN against Linux and the bvisor guest policy."""
import ctypes as c
import errno
import os
import select
import socket
import sys

if "Ring" not in globals():
    from uring import Ring, syscall


def async_wakeups(q, sock):
    # EVENTFD_ASYNC selects completions from a worker. Even an invalid
    # direction reaches that worker after successful descriptor lookup.
    for flags, masked, wake in ((4, False, True), (4 | 64, False, True),
                                (0, True, False), (64, False, False)):
        ev = os.eventfd(0, os.EFD_NONBLOCK)
        try:
            slot = c.c_int(ev)
            syscall(427, q.fd, 7, c.addressof(slot), 1)
            q.put(q.cq[6], int(masked))
            q.push(34, 40, sock.fileno(), length=3, flags=flags)
            q.push(0, 41)
            expected = {(41, 0, 0)}
            if not flags & 64:
                expected.add((40, -errno.EINVAL, 0))
            assert q.submit(2, len(expected)) == 2
            assert {q.pop() for _ in expected} == expected
            if wake:
                assert select.select([ev], [], [], 1)[0] and os.eventfd_read(ev) > 0
            else:
                assert not select.select([ev], [], [], 0.01)[0]
            q.put(q.cq[6], 0)
            syscall(427, q.fd, 5, 0, 0)
        finally:
            os.close(ev)


def check(mode):
    q = Ring(8)

    def one(fd, how=2, expected=0, **kw):
        q.push(34, 11, fd, length=how, **kw)
        assert q.submit(1, 1) == 1
        got = q.pop()
        assert got == (11, -expected, 0), (got, expected, how, kw)

    try:
        if mode == "host":
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.bind(("127.0.0.1", 0))
                sock.connect(sock.getsockname())
                one(sock.fileno(), expected=errno.EOPNOTSUPP)
                assert sock.send(b"ok") == 2 and sock.recv(2) == b"ok"
            with socket.socket() as sock:
                one(sock.fileno(), expected=errno.EOPNOTSUPP)
            return

        one(-1, expected=errno.EBADF)
        with open("/dev/null", "rb") as f:
            one(f.fileno(), expected=errno.ENOTSOCK)
        if mode == "guest":
            a, b = socket.socketpair()
            with a, b:
                one(a.fileno(), expected=errno.EOPNOTSUPP)
                a.sendall(b"ok")
                assert b.recv(2) == b"ok"

        for family, ip in [(2, "127.0.0.1"), (10, "::1")]:
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                one(sock.fileno(), expected=errno.ENOTCONN)
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.bind((ip, 0))
                sock.connect(sock.getsockname())
                one(sock.fileno(), 3, errno.EINVAL)
                async_wakeups(q, sock)
                for field in ["offset", "buf", "op_flags", "buf_index", "file_index"]:
                    one(sock.fileno(), expected=errno.EINVAL, **{field: 1})
                assert sock.send(b"ready") == 5
                one(sock.fileno(), socket.SHUT_RD)
                assert sock.recv(64) == b"ready" and sock.recv(64) == b""
                one(sock.fileno(), socket.SHUT_RDWR)
                try:
                    sock.send(b"blocked")
                except BrokenPipeError:
                    pass
                else:
                    raise AssertionError("UDP writer still open")

            with socket.socket(family) as listener, socket.socket(family) as client:
                listener.bind((ip, 0))
                listener.listen()
                client.connect(listener.getsockname())
                peer, _ = listener.accept()
                with peer:
                    # Socket errors preserve a soft link. Lookup errors break it.
                    for flags, fd, rc, outcome in ((4, client.fileno(), -errno.EINVAL, 0),
                                                   (8, client.fileno(), -errno.EINVAL, 0),
                                                   (4, -1, -errno.EBADF, -errno.ECANCELED)):
                        q.push(34, 31, fd, length=3, flags=flags)
                        q.push(0, 32)
                        assert q.submit(2, 2) == 2
                        assert {q.pop(), q.pop()} == {(31, rc, 0), (32, outcome, 0)}
                    q.push(34, 35, client.fileno(), length=3, flags=4 | 64)
                    q.push(0, 36)
                    assert q.submit(2, 1) == 2 and q.pop() == (36, 0, 0)
                    client.sendall(b"hello")
                    alias = os.dup(client.fileno())
                    try:
                        one(alias, socket.SHUT_WR)
                    finally:
                        os.close(alias)
                    assert peer.recv(64) == b"hello" and peer.recv(64) == b""
                    peer.sendall(b"reply")
                    q.push(34, 33, peer.fileno(), length=1, flags=4 | 64)
                    q.push(0, 34)
                    assert q.submit(2, 1) == 2 and q.pop() == (34, 0, 0)
                    assert client.recv(64) == b"reply" and client.recv(64) == b""
    finally:
        q.close()


if __name__ == "__main__":
    check(sys.argv[1] if len(sys.argv) > 1 else "linux")
    print("ring shutdown")
