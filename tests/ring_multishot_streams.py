"""Compare private TCP multishot completion order and buffer contents with Linux."""
import ctypes as c
import errno
import mmap
import os
import select
import socket
import struct
import sys

if "Ring" not in globals():
    from uring import Ring, CQE32, NO_SQARRAY, SQE128, addr, syscall


def check(q, server, client, op, mode):
    group = 41 + op
    prefix = 23 if op == 10 else 0
    step = prefix + 3
    output = c.create_string_buffer(b"@" * 1024)
    target = addr(output)
    # A seven-byte name area must remain untouched on a stream.
    header = c.create_string_buffer(struct.pack("=QQQQQQQ", 1, 7, 0, 0, 0, 0, 0))

    def provide(n, first, size=step):
        q.push(31, 1, n, buf=target, length=size, offset=first, buf_index=group)
        assert q.submit(1, 1) == 1 and q.pop() == (1, 0, 0)

    def receive(*expected, flags=64, priority=2):
        before = header.raw
        q.push(op, 2, server.fileno(), buf=addr(header) if op == 10 else 0, length=int(op == 10),
               flags=32, buf_index=group, op_flags=flags, ioprio=priority)
        assert q.submit(1, 1) == 1
        got = [q.pop()[1:] for _ in expected]
        assert got == list(expected) and q.read(q.cq[0]) == q.read(q.cq[1]), (op, got, expected)
        assert before == header.raw

    def shot(n, bid, flags=6):
        return n + prefix, (bid << 16) | 1 | flags

    def record(data):
        if op == 27:
            return data
        return struct.pack("=4I", 0, 0, len(data), 0) + b"@" * 7 + data

    again, empty = (-errno.EAGAIN, 0), (-errno.ENOBUFS, 0)
    provide(2, 13)
    if mode == "host":
        client.sendall(b"safe")
        receive((-errno.EOPNOTSUPP, 0))
        assert server.recv(8) == b"safe" and output.value == b"@" * 1024
        return
    receive(again)
    client.sendall(b"abcde")
    receive(again, priority=3)
    receive(shot(3, 13), shot(3, 14), empty, flags=64 | socket.MSG_PEEK)
    assert output.raw[:step * 2] == record(b"abc") * 2
    provide(2, 21)
    # Draining the last byte gives EAGAIN even if no buffer is left.
    receive(shot(3, 21), shot(2, 22, 2), again)
    assert output.raw[:step * 2] == record(b"abc") + record(b"de") + b"c"
    receive(empty)
    client.sendall(b"1234567")
    provide(2, 29)
    receive(shot(3, 29), shot(3, 30), empty, flags=64 | socket.MSG_TRUNC)
    status = record(b"abc")
    assert output.raw[:step * 2] == status + status[:-3] + b"dec"
    assert server.recv(8) == b"7"

    # Reuse one incremental slot, including the embedded header bytes.
    with mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE) as app:
        struct.pack_into("=QIHH", app, 0, target, step * 2, 77, 1)
        reg = c.create_string_buffer(struct.pack("=QIHH24x", addr(c.c_char.from_buffer(app)), 4, group, 2))
        syscall(427, q.fd, 22, addr(reg), 1)
        client.sendall(b"one")
        receive(shot(3, 77, 18), again)
        assert struct.unpack_from("=QI", app) == (target + step, step)
        client.sendall(b"two")
        receive(shot(3, 77, 2), again)
        assert output.raw[:step * 2] == record(b"one") + record(b"two")
        reg = c.create_string_buffer(struct.pack("=QIHH24x", 0, 0, group, 0))
        syscall(427, q.fd, 23, addr(reg), 1)

    if mode == "guest":
        # The last free CQE must end the operation before another read.
        provide(17, 60000)
        client.sendall(b"xyz" * 17)
        receive(*(shot(3, 60000 + i) for i in range(15)), shot(3, 60015, 4))
        receive(shot(3, 60016, 2), again)
        assert output.raw[:17 * step] == record(b"xyz") * 17
    if op == 10:
        provide(1, 83, prefix - 1)
        client.sendall(b"ok")
        receive((-errno.EFAULT, 0))
        assert server.recv(2) == b"ok"
        q.push(32, 3, 1, buf_index=group)
        assert q.submit(1, 1) == 1 and q.pop() == (3, 1, 0)

    output.raw = b"@" * 1024
    provide(3, 91)
    client.sendall(b"end!")
    client.shutdown(socket.SHUT_WR)
    events = select.poll()
    events.register(server, select.POLLRDHUP)
    assert events.poll(1000)[0][1] & select.POLLRDHUP
    receive(shot(3, 91), shot(1, 92), shot(0, 93, 4) if op == 10 else (0, 4))
    expected = record(b"end") + record(b"!") + b"@@" + record(b"")
    assert output.raw[:step * 3] == expected.ljust(step * 3, b"@")
    receive(empty if op == 10 else (0, 4))


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) == 2 else "linux"
    for family, host in [(2, "127.0.0.1"), (10, "::1")]:
        for op in (27, 10):
            q = Ring(8, CQE32 | NO_SQARRAY | SQE128)
            try:
                with socket.socket(family) as listener, socket.socket(family) as client:
                    listener.bind((host, 0))
                    listener.listen()
                    client.connect(listener.getsockname())
                    server, _ = listener.accept()
                    with server:
                        check(q, server, client, op, mode)
            finally:
                q.close()
    os.write(1, b"multishot streams\n")
