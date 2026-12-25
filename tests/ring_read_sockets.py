"""Run on Linux or under bvisor --iouring."""
import ctypes as c
import errno
import socket
import sys
import threading

if "Ring" not in globals():
    from uring import Ring, CQE32, SQE128, addr


def result(q, want):
    assert q.submit(1, 1) == 1
    got = q.pop()
    assert got == want, (got, want)


def reads(family, kind):
    tcp = kind == socket.SOCK_STREAM
    host = "::1" if family == socket.AF_INET6 else "127.0.0.1"
    q = Ring(8, CQE32 | SQE128)
    data = c.create_string_buffer(b"@" * 64)
    ptr = addr(data)
    with socket.socket(family, kind) as bound, socket.socket(family, kind) as sender:
        bound.bind((host, 0))
        if tcp:
            bound.listen()
        sender.connect(bound.getsockname())
        with bound.accept()[0] if tcp else bound.dup() as target:
            fd = target.fileno()
            target.setblocking(False)
            sender.send(b"one")
            q.push(22, 1, fd, length=3, buf=ptr, offset=1)
            result(q, (1, -errno.ESPIPE, 0))
            q.push(22, 2, fd, length=6, buf=ptr, offset=2**64 - 1)
            result(q, (2, 3, 0))
            assert data.raw[:4] == b"one@"
            table = (c.c_ulong * 4)(ptr + 8, 3, ptr + 4, 2)
            q.push(1, 3, fd, length=2, buf=addr(table))
            later = threading.Timer(.04, sender.send, args=(b"split",))
            later.start()
            result(q, (3, 5, 0))
            later.join(2)
            assert data.raw[4:11] == b"it@@spl"
            # Cancellation still identifies the reserved legacy buffer.
            q.push(31, 4, 5, buf=ptr + 12, length=4, offset=6, buf_index=2)
            result(q, (4, 0, 0))
            ts = (c.c_long * 2)(0, 20_000_000)
            q.push(22, 5, fd, flags=32 | 4, buf_index=2)
            q.push(15, 6, buf=addr(ts), length=1)
            assert q.submit(2, 2) == 2
            got = sorted([q.pop(), q.pop()])
            assert got == [(5, -errno.ECANCELED, 6 << 16 | 1), (6, -errno.ETIME, 0)], got
            assert data.raw[12:16] == b"@@@@"
            sender.send(b"data")
            q.push(22, 7, fd, flags=32, buf_index=2)
            result(q, (7, 4, 7 << 16 | 1))
            assert data.raw[16:20] == b"data"
            # Non-seekable socket reads still return the selected ID.
            sender.send(b"done")
            q.push(22, 8, fd, flags=32, buf_index=2, offset=2)
            result(q, (8, -errno.ESPIPE, 8 << 16 | 1))
            q.push(22, 9, fd, flags=32, buf_index=2)
            result(q, (9, 4, 9 << 16 | 1))
            assert data.raw[20:28] == b"@@@@done"
            if tcp:
                sender.shutdown(socket.SHUT_WR)
            else:
                sender.send(b"")
            q.push(22, 10, fd, flags=32, buf_index=2)
            result(q, (10, 0, 10 << 16 | 1))
            assert data.raw[28:32] == b"@@@@"
    q.close()


def denied(local):
    q = Ring(8)
    data = c.create_string_buffer(4)
    if local:
        a, b = socket.socketpair()
        with a, b:
            b.sendall(b"safe")
            q.push(22, 11, a.fileno(), buf=addr(data), length=4)
            result(q, (11, -errno.EOPNOTSUPP, 0))
            assert a.recv(4) == b"safe"
    else:
        for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
            with socket.socket(socket.AF_INET, kind) as s:
                q.push(22, 12, s.fileno(), length=4, buf=addr(data))
                result(q, (12, -errno.EOPNOTSUPP, 0))
    q.close()


if __name__ == "__main__":
    if sys.argv[1:] == ["host"]:
        denied(False)
    else:
        for family in (socket.AF_INET, socket.AF_INET6):
            for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
                reads(family, kind)
        if sys.argv[1:] == ["guest"]:
            denied(True)
    print("socket reads")
