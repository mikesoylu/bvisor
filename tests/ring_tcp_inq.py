"""Compare TCP_INQ control records on io_uring RECVMSG with native Linux."""
import ctypes as c
import errno
import os
import socket
import struct
import threading
import time

if "Ring" not in globals():
    from uring import Ring, addr


def expected(capacity, remaining):
    used = min(capacity, 24) if capacity >= 16 else 0
    flags = socket.MSG_CTRUNC if capacity < 20 else 0
    n = min(used, 20)
    message = struct.pack("=QIII", n, socket.IPPROTO_TCP, 36, remaining)[:n]
    return used, flags, message.ljust(capacity, b"@")


def check(q, family, ip, checkpoint):
    with socket.socket(family) as listener, socket.socket(family) as client:
        listener.bind((ip, 0))
        listener.listen(4)
        client.connect(listener.getsockname())
        server, _ = listener.accept()
        with server:
            server.setsockopt(6, 36, 1)
            client.sendall(b"123456789")
            if checkpoint is not None:
                checkpoint()
            assert server.getsockopt(6, 36) == 1 and client.getsockopt(6, 36) == 0

            def receive(cap, want, remaining, opflags=64, limit=1):
                target = c.create_string_buffer(b"@" * 64)
                vectors = (c.c_ulong * 2)(addr(target), limit)
                hdr = c.create_string_buffer(struct.pack("=7Q", 0, 0, addr(vectors), 1, addr(target)+8, cap, 0))
                q.push(10, 1, server.fileno(), length=1, buf=addr(hdr), op_flags=opflags)
                assert q.submit(1, 1) == 1
                flags = 4 if remaining else 0
                got = q.pop()
                assert got == (1, len(want), flags), (cap, got)
                used, mask, data = expected(cap, remaining)
                assert target.raw[:8] == want.ljust(8, b"@")
                assert struct.unpack_from("=QI", hdr, 40) == (used, mask), (cap, hdr.raw)
                assert target.raw[8:64] == data.ljust(56, b"@"), (cap, target.raw[8:64])

            receive(32, b"1", 9, 64 | socket.MSG_PEEK)
            for i, cap in enumerate((32, 24, 22, 20, 19, 16, 14, 0, 1)):
                receive(cap, bytes([49+i]), 8-i)

            # The full reserved control area separates header and data,
            # even when fewer bytes are occupied by the message itself.
            for i, cap in enumerate((32, 19, 0)):
                client.sendall(b"abcdef")
                assert server.recv(6, socket.MSG_PEEK | socket.MSG_WAITALL) == b"abcdef"
                hdr = c.create_string_buffer(struct.pack("=7Q", 0, 7, 0, 0, 0, cap, 0))
                output = c.create_string_buffer(b"@" * 256)
                step = 16 + 7 + cap + 3
                q.push(31, 1, 2, buf=addr(output), length=step, offset=20, buf_index=i+1)
                assert q.submit(1, 1) == 1 and q.pop() == (1, 0, 0)
                q.push(10, 2, server.fileno(), length=1, buf=addr(hdr), op_flags=64,
                       flags=32, buf_index=i+1, ioprio=2)
                assert q.submit(1, 1) == 1
                for j, want in enumerate((b"abc", b"def")):
                    got = q.pop()
                    assert got == (2, step, (20+j) << 16 | (3 if j else 7)), got
                    used, mask, data = expected(cap, 0 if j else 3)
                    record = struct.pack("=4I", 0, used, 3, mask) + b"@" * 7 + data + want
                    assert output.raw[j*step:(j+1)*step] == record, (cap, record, output.raw[:2*step])
                assert q.pop() == (2, -errno.EAGAIN, 0)
                assert q.read(q.cq[0]) == q.read(q.cq[1])

            # A control buffer makes the first successful receive final,
            # even if WAITALL requested more data than was available.
            def delayed():
                time.sleep(.025)
                client.sendall(b"ab")
            worker = threading.Thread(target=delayed)
            worker.start()
            receive(24, b"ab", 0, socket.MSG_WAITALL, 6)
            worker.join()
            client.sendall(b"Z")
            client.shutdown(socket.SHUT_WR)
            receive(24, b"Z", 1)
            receive(32, b"", 1)
            server.setsockopt(6, 36, 0)
            assert server.recvmsg(1, 32)[:3] == (b"", [], 0)


if __name__ == "__main__":
    ring = Ring(16)
    try:
        check(ring, socket.AF_INET, "127.0.0.1", globals().get("barrier"))
        check(ring, socket.AF_INET6, "::1", None)
    finally:
        ring.close()
    os.write(1, b"TCP queue hints\n")
