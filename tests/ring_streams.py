"""Check TCP send, receive and completion flags against Linux io_uring."""
import ctypes as c
import errno
import os
import select
import socket
import struct
import sys
import threading
import time

if "Ring" not in globals():
    from uring import Ring, CQE32, SQE128, NO_SQARRAY, addr


def delayed_stream(q, reader, writer):
    data = c.create_string_buffer(32)
    vectors = (c.c_ulong * 4)(addr(data), 3, addr(data) + 6, 5)
    hdr = c.create_string_buffer(struct.pack("=QQQQQQQ", 0, 0, addr(vectors), 2, 0, 0, 0))

    def arm(tag, fd, op=27, **kw):
        result = []
        q.push(op, tag, fd, buf=addr(data) if op == 27 else addr(hdr), length=12 if op == 27 else 1, **kw)
        thread = threading.Thread(target=lambda: result.append(q.submit(1, 1)), daemon=True)
        thread.start()
        end = time.monotonic() + 2
        while q.read(q.sq[0]) != q.read(q.sq[1]) and time.monotonic() < end:
            time.sleep(.001)
        assert q.read(q.sq[0]) == q.read(q.sq[1])
        thread.join(.01)
        assert thread.is_alive()
        return thread, result

    def finish(task, tag, value, flags=0):
        task[0].join(2)
        assert task[1] == [1], task[1]
        got = q.pop()
        assert got == (tag, value, flags), (got, tag, value, flags)

    # The active operation holds the original socket across dup2.
    with reader.dup() as stream:
        pending = arm(51, stream.fileno())
        os.dup2(writer.fileno(), stream.fileno())
        writer.sendall(b"pinned")
        finish(pending, 51, 6)
        assert data.raw[:6] == b"pinned"
    pending = arm(52, reader.fileno(), 10, ioprio=1)
    vectors[2] = 1
    writer.sendall(b"12345678")
    finish(pending, 52, 8)
    assert data.raw[:3] == b"123" and data.raw[6:11] == b"45678"
    pending = arm(53, reader.fileno())
    q.push(14, 54, buf=53)
    assert q.submit(1, 2) == 1
    pending[0].join(2)
    assert pending[1] == [1]
    assert sorted([q.pop(), q.pop()]) == [(53, -errno.ECANCELED, 0), (54, 0, 0)]
    duration = (c.c_long * 2)(0, 10000000)
    q.push(27, 55, reader.fileno(), buf=addr(data), length=10, flags=4)
    q.push(15, 56, buf=addr(duration), length=1)
    assert q.submit(2, 2) == 2
    assert sorted([q.pop(), q.pop()]) == [(55, -errno.ECANCELED, 0), (56, -errno.ETIME, 0)]
    q.push(31, 57, 1, buf=addr(data), length=7, offset=31, buf_index=96)
    assert q.submit(1, 1) == 1 and q.pop() == (57, 0, 0)
    pending = arm(58, reader.fileno(), flags=32, buf_index=96)
    writer.sendall(b"resumed")
    finish(pending, 58, 7, 31 << 16 | 1)
    assert data.raw[:7] == b"resumed"


def wait_all(q, reader, writer):
    data = c.create_string_buffer(b"@" * 20)
    vectors = (c.c_ulong * 6)(addr(data), 3, addr(data) + 5, 2, addr(data) + 9, 3)
    header = c.create_string_buffer(struct.pack("=QQQQQQQ", 0, 0, addr(vectors), 3, 0, 0, 0))
    duration = (c.c_long * 2)(0, 40000000)

    def submit(op, action):
        data.raw = b"@" * len(data)
        vectors[4] = addr(data) + 9
        linked = action == "timeout"
        writer.sendall(b"ab")
        q.push(op, 60, reader.fileno(), buf=addr(data if op == 27 else header),
               length=8 if op == 27 else 1, flags=4 if linked else 0, op_flags=socket.MSG_WAITALL,
               ioprio=int(action == "cancel"))
        if linked:
            q.push(15, 61, buf=addr(duration), length=1)
        count = 2 if linked else 1
        result = []
        thread = threading.Thread(target=lambda: result.append(q.submit(count, count)), daemon=True)
        thread.start()

        def copied(prefix):
            end = time.monotonic() + 2
            while not data.raw.startswith(prefix) and time.monotonic() < end:
                time.sleep(.001)
            assert data.raw.startswith(prefix), (op, action, data.raw, prefix)

        copied(b"ab")
        if not linked:
            assert thread.is_alive() and q.read(q.cq[0]) == q.read(q.cq[1])
        if action == "cancel":
            q.push(14, 62, buf=60)
            assert q.submit(1, 2) == 1
        elif action == "full":
            # The remainder must use the imported iovecs. The next
            # partial read crosses a boundary and ends on another.
            vectors[4] = 1
            writer.sendall(b"cde")
            copied(b"abcde" if op == 27 else b"abc@@de")
            assert thread.is_alive()
            writer.sendall(b"fgh")
        elif action == "eof":
            writer.shutdown(socket.SHUT_WR)
        thread.join(2)
        assert result == [count], (op, action, data.raw, result)
        if action == "cancel":
            assert sorted((q.pop(), q.pop())) == [(60, 2, 0), (62, 0, 0)]
        elif linked:
            assert sorted((q.pop(), q.pop())) == [(60, 2, 0), (61, -errno.ETIME, 0)]
        elif action == "eof":
            assert q.pop() == (60, 2, 4)
        else:
            assert q.pop() == (60, 8, 0)
            expected = b"abcdefgh" if op == 27 else b"abc@@de@@fgh"
            assert data.raw == expected.ljust(len(data), b"@"), data.raw
        if action != "full":
            assert data.raw == b"ab" + b"@" * (len(data) - 2)

    for op in (27, 10):
        for action in ("full", "timeout", "cancel"):
            submit(op, action)
    submit(27 if reader.family == socket.AF_INET else 10, "eof")


def mixed_batch(q, listener, client, server, mode):
    # Exercise both RECV opcodes on aliases and on different open files.
    target = c.create_string_buffer(b"." * 32)
    base = addr(target)
    vec = (c.c_ulong * 4)(base + 4, 2, base + 7, 1)
    header = c.create_string_buffer(struct.pack("=QQQQQQQ", 0, 0, addr(vec), 2, 0, 0, 0))
    with server.dup() as alias, socket.socket(server.family, socket.SOCK_DGRAM) as udp:
        udp.bind((server.getsockname()[0], 0))
        udp.sendto(b"udp", udp.getsockname())
        client.sendall(b"abcdefghijk")
        server.sendall(b"12345")
        q.push(27, 1, server.fileno(), buf=base, length=3, op_flags=64)
        q.push(10, 2, alias.fileno(), buf=addr(header), length=1, op_flags=64)
        q.push(27, 3, udp.fileno(), buf=base + 9, length=3, op_flags=64)
        q.push(27, 4, server.fileno(), buf=base + 12, length=2, op_flags=64 | socket.MSG_TRUNC)
        q.push(27, 5, client.fileno(), buf=base + 14, length=5, op_flags=64)
        q.push(27, 6, client.fileno(), buf=base, length=8, op_flags=64)
        q.push(27, 7, alias.fileno(), buf=base + 20, length=8, op_flags=64)
        q.push(27, 8, -1, buf=base, length=8, op_flags=64)
        assert q.submit(8, 8) == 8
        got = sorted(q.pop() for _ in range(8))
        assert got == [(1, 3, 4), (2, 3, 4), (3, 3, 0), (4, 2, 4), (5, 5, 0),
                       (6, -errno.EAGAIN, 0), (7, 3, 0), (8, -errno.EBADF, 0)], got
        assert target.raw[:23] == b"abc.de.f.udp..12345.ijk", target.raw

        if mode == "guest":
            client.sendall(b"xyz")
            left, right = socket.socketpair()
            with left, right, os.fdopen(os.eventfd(1), "rb", buffering=0) as event:
                left.sendall(b"unix")
                for index, sock in enumerate([alias, right, listener, event, server, alias]):
                    q.push(27, index, sock.fileno(), buf=1 if index == 4 else base + index,
                           length=1 if index != 5 else 2, op_flags=64)
                assert q.submit(6, 6) == 6
                got = [q.pop() for _ in range(6)]
                assert got == [(0, 1, 4), (1, -errno.EOPNOTSUPP, 0), (2, -errno.EOPNOTSUPP, 0),
                               (3, -errno.ENOTSOCK, 0), (4, -errno.EFAULT, 0), (5, 2, 0)], got
                assert target.raw[:7] == b"xbc.dyz", target.raw
                assert right.recv(4) == b"unix"


def stream(q, family, ip, mode, checkpoint):
    data = c.create_string_buffer(65536)
    base = addr(data)
    group = 84

    def one(sock, want, op=27, size=32, buf=base, flags=64, cflags=0, sqflags=0, **kw):
        q.push(op, 99, sock.fileno(), buf=buf, length=size, op_flags=flags, flags=sqflags, **kw)
        assert q.submit(1, 1) == 1
        got = q.pop()
        assert got == (99, want, cflags), (got, want, op, flags, cflags, kw)

    with socket.socket(family) as listener, socket.socket(family) as client:
        if mode != "host":
            one(client, -errno.ENOTCONN)
            one(client, -errno.EPIPE, 26)
        listener.bind((ip, 0))
        listener.listen()
        client.connect(listener.getsockname())
        server, _ = listener.accept()
        with server:
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            client.sendall(b"test")
            if mode == "host":
                for op in (26, 27, 9, 10):
                    one(server, -errno.EOPNOTSUPP, op)
                assert server.recv(4) == b"test"
                assert data.raw == bytes(len(data))
                assert not select.select([client], [], [], 0)[0]
                return
            # Restore a consumed multishot edge while data remains queued.
            q.push(6, 40, server.fileno(), length=1, op_flags=select.POLLIN)
            assert q.submit(1, 1) == 1 and q.pop() == (40, select.POLLIN, 2)
            if checkpoint is not None:
                checkpoint()
            assert q.submit(0) == 0 and q.read(q.cq[0]) == q.read(q.cq[1])
            one(server, 4, flags=0)
            assert data.raw[:4] == b"test"
            one(server, -errno.EAGAIN)
            client.sendall(b"edge")
            assert q.submit(0, 1) == 0 and q.pop() == (40, select.POLLIN, 2)
            assert server.recv(8) == b"edge"
            q.push(7, 41, buf=40)
            assert q.submit(1, 2) == 1
            assert sorted((q.pop(), q.pop())) == [(40, -errno.ECANCELED, 0), (41, 0, 0)]
            one(client, -errno.EAGAIN, 26, ioprio=1)
            one(client, 0, 26, size=0, buf=0)
            one(server, -errno.EAGAIN)
            payload = b"\x00Hello\xff TCP\n"
            data.raw = payload
            one(client, len(payload), 26, len(payload), flags=socket.MSG_NOSIGNAL)
            data.raw = b"!" * len(payload)
            one(server, -errno.EAGAIN, ioprio=1)
            one(server, 0, size=0, cflags=4)
            one(server, 3, size=3, flags=socket.MSG_PEEK, cflags=4)
            assert data.raw[:4] == payload[:3] + b"!"
            one(server, 4, size=4, flags=64 | socket.MSG_TRUNC, cflags=4)
            assert data.raw[:4] == payload[:3] + b"!"
            one(server, 2, size=2, cflags=4, flags=0, ioprio=1)
            assert data.raw[:2] == payload[4:6]
            one(server, len(payload) - 6)
            assert data.raw[:len(payload) - 6] == payload[6:]

            # Two non-contiguous vectors. RECVMSG returns no source address.
            data.raw = b"abcdefghij"
            vectors = (c.c_ulong * 6)(base + 6, 4, 0, 0, base, 3)
            hdr = c.create_string_buffer(56)
            name = c.create_string_buffer(b"x" * 32)
            struct.pack_into("=QI4xQQQQI", hdr, 0, 0, 0, addr(vectors), 3, 0, 0, 0)
            one(client, 7, 9, 1, addr(hdr))
            assert server.recv(16) == b"ghijabc"
            for op, buf, size, payload in ((47, base, 4, b"abcd"), (48, addr(hdr), 1, b"ghijabc")):
                q.push(op, 59, client.fileno(), buf=buf, length=size, ioprio=8, op_flags=64)
                assert q.submit(1, 1) == 1 and q.pop() == (59, len(payload), 2)
                assert server.recv(16) == payload
                assert q.submit(0, 1) == 0
                note = q.pop()
                assert note == (59, -(1 << 31), 8), note
            server.sendall(b"0123456789")
            struct.pack_into("=QI4xQQQQI", hdr, 0, addr(name), 32, addr(vectors), 3, 0, 0, 7)
            one(client, 7, 10, 1, addr(hdr), cflags=4)
            assert struct.unpack_from("=I", hdr, 8) == (0,)
            assert struct.unpack_from("=QI", hdr, 40) == (0, 0)
            assert name.value == b"x" * 32 and data.raw[:10] == b"456def0123"
            one(client, 3, 10, 1, addr(hdr), flags=0)
            assert data.raw[6:10] == b"7893"

            # Successful linked sends can suppress their own completion.
            q.push(26, 20, client.fileno(), buf=base, length=4, flags=4 | 64)
            q.push(27, 21, server.fileno(), buf=base + 10, length=4, op_flags=64)
            assert q.submit(2, 1) == 2 and q.pop() == (21, 4, 0)
            assert data.raw[10:14] == b"456d"
            q.push(31, 44, 3, buf=base, length=8, offset=11, buf_index=group)
            assert q.submit(1, 1) == 1 and q.pop() == (44, 0, 0)
            client.sendall(b"abcdefghij")
            one(server, 8, size=0, buf=0, cflags=11 << 16 | 5, buf_index=group, sqflags=32)
            one(server, 2, size=8, buf=0, cflags=12 << 16 | 1, buf_index=group, sqflags=32)
            assert data.raw[:10] == b"abcdefghij"
            one(client, 8, 26, size=0, buf=0, cflags=13 << 16 | 1, buf_index=group, sqflags=32)
            assert server.recv(16) == data.raw[16:24]

            mixed_batch(q, listener, client, server, mode)
            delayed_stream(q, server, client)
            if mode == "guest":
                # Without GETEVENTS the operation cannot outlive enter.
                q.push(27, 65, server.fileno(), buf=base, length=12)
                assert q.submit(1) == 1 and q.pop() == (65, -errno.EOPNOTSUPP, 0)
                client.sendall(b"safe")
                one(server, -errno.EOPNOTSUPP, flags=socket.MSG_WAITALL | socket.MSG_PEEK)
                one(server, -errno.EOPNOTSUPP, flags=socket.MSG_ERRQUEUE)
                one(server, -errno.EFAULT, buf=1)
                assert server.recv(16) == b"safe"
                # A gather fault cannot transmit a partial message.
                struct.pack_into("=QI4xQQQQI", hdr, 0, 0, 0, addr(vectors), 3, 0, 0, 0)
                vectors[4] = 1
                one(client, -errno.EFAULT, 9, 1, addr(hdr))
                assert not select.select([server], [], [], 0)[0]
            client.sendall(b"final")
            client.shutdown(socket.SHUT_WR)
            events = select.poll()
            events.register(server, select.POLLRDHUP)
            assert events.poll(1000)[0][1] & select.POLLRDHUP
            one(server, 5, cflags=4)
            assert data.raw[:5] == b"final"
            one(server, 0, cflags=4)
            one(server, 5, 26, size=5)
            assert client.recv(16) == b"final"
            wait_all(q, client, server)
            one(server, 0, cflags=4)
            one(server, -errno.EPIPE, 26, size=5)


if __name__ == "__main__":
    q = Ring(8, CQE32 | SQE128 | NO_SQARRAY)
    try:
        mode = "guest" if "barrier" in globals() else (sys.argv[1] if len(sys.argv) == 2 else "linux")
        stream(q, 2, "127.0.0.1", mode, globals().get("barrier"))
        stream(q, 10, "::1", mode, None)
    finally:
        q.close()
    os.write(1, b"ring streams\n")
