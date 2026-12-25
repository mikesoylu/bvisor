"""Timed TCP ring enters with full payload and completion checks."""
import ctypes as c
import errno
import json
import socket
import struct
import time

if "Ring" not in globals():
    from uring import Ring, addr


def measure(q, client, server, op, count, length):
    target = c.create_string_buffer(count * length)
    headers = c.create_string_buffer(count * 56)
    vectors = (c.c_ulong * (4 * count))()
    for i in range(count):
        start = addr(target) + i * length
        vectors[4*i:4*i+4] = start, length // 2, start + length // 2, length // 2
        struct.pack_into("=QQQQQQQ", headers, i * 56, 0, 0, addr(vectors) + 32 * i, 2, 0, 0, 0)
    elapsed = 0
    loops = 192
    for iteration in range(-12, loops):
        payload = b"".join(struct.pack("=ii", iteration, i) + bytes(length - 8) for i in range(count))
        client.sendall(payload)
        # One exact payload must be queued before the first receive.
        assert server.recv(len(payload), socket.MSG_WAITALL | socket.MSG_PEEK) == payload
        for i in range(count):
            buf = addr(headers) + i * 56 if op == 10 else addr(target) + i * length
            q.push(op, i, server.fileno(), buf=buf, length=1 if op == 10 else length,
                   op_flags=socket.MSG_DONTWAIT)
        start = time.perf_counter_ns()
        n = q.submit(count, count)
        delta = time.perf_counter_ns() - start
        assert n == count
        if iteration >= 0:
            elapsed += delta
        for i in range(count):
            got = q.pop()
            assert got == (i, length, 4 if i + 1 < count else 0), (op, count, length, got)
            if op == 10:
                assert struct.unpack_from("=QI", headers, i*56 + 40) == (0, 0)
        assert target.raw == payload
        assert q.read(q.cq[0]) == q.read(q.cq[1])
    return elapsed / (1000 * loops * count)


def run():
    q = Ring(32)
    try:
        with socket.socket() as listener, socket.socket() as client:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            client.connect(listener.getsockname())
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            server, _ = listener.accept()
            with server:
                buf = c.create_string_buffer(4)
                client.sendall(b"test")
                q.push(27, 1, server.fileno(), buf=addr(buf), length=4, op_flags=socket.MSG_DONTWAIT)
                assert q.submit(1, 1) == 1
                got = q.pop()
                if got in [(1, -e, 0) for e in (errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP)]:
                    return {"error": "TCP RECV returned " + errno.errorcode[-got[1]]}
                assert got == (1, 4, 0) and buf.raw == b"test"
                samples = {}
                for length, count in ((64, 1), (64, 8), (64, 32), (4096, 8)):
                    for label, op in (("recv", 27), ("msg", 10)):
                        samples[f"{label}_{length}_x{count}"] = measure(q, client, server, op, count, length)
                return samples
    finally:
        q.close()


if __name__ == "__main__":
    print(json.dumps(run()))
