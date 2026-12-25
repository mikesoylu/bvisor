"""Compare stream bundle results, producer heads and payloads with Linux."""
import ctypes as c
import errno
import mmap
import select
import socket
import struct
import sys
import threading
import time

if "Ring" not in globals():
    from uring import Ring, CQE32, NO_SQARRAY, SQE128, addr, syscall


def check(q, client, server, page, inc, policy):
    group = 39
    cells = c.create_string_buffer(b"@" * 256)
    base = addr(cells)
    dest = addr(c.c_char.from_buffer(page))
    reg = c.create_string_buffer(struct.pack("=QIHH24x", dest, 4, group, inc * 2))
    syscall(427, q.fd, 22, addr(reg), 1)

    def publish(first, end, source=b""):
        for i in range(first, end):
            offset = i * 8
            cells[offset:offset+4] = source[(i-first)*4:(i-first+1)*4] or b"@@@@"
            struct.pack_into("=QIH", page, 16*(i % 4), base+offset, 4, 100+i*7)
        struct.pack_into("=H", page, 14, end)

    def head(expected):
        result = (c.c_uint32 * 10)(group)
        syscall(427, q.fd, 26, addr(result), 1)
        assert result[1] == expected, (result[1], expected)

    def submit(*results, op=27, length=0, level=16, options=64):
        q.push(op, 77, server.fileno(), length=length, flags=32,
               buf_index=group, ioprio=level, op_flags=options)
        assert q.submit(1, 1) == 1
        got = [q.pop()[1:] for _ in results]
        assert got == list(results) and q.read(q.cq[0]) == q.read(q.cq[1]), (inc, got, results)

    def bid(i, flags=0):
        return ((100+i*7) << 16) | flags | 1

    again = (-errno.EAGAIN, 0)
    publish(0, 4)
    client.sendall(b"abcdefghij")
    if policy == "host":
        submit((-errno.EOPNOTSUPP, 0))
        submit((-errno.EOPNOTSUPP, 0), op=26)
        head(0)
        assert server.recv(10) == b"abcdefghij" and cells.value == b"@" * 256
        return

    # The first four bytes size a second selection for the same CQE.
    # Only incremental rings can consume part of the last slot here.
    if inc:
        submit((10, bid(0, 18)), again, level=18)
        assert struct.unpack_from("=QI", page, 32) == (base+18, 2)
        head(2)
        client.sendall(b"kl")
        submit((2, bid(2)))
    else:
        submit((8, bid(0, 6)), (2, bid(2, 2)), again, level=18)
    head(3)
    assert cells.raw[:24] == b"abcd@@@@efgh@@@@ij" + (b"kl" if inc else b"@@") + b"@@@@"

    # A wrapped send starts with a length-limited batch and sends
    # the rest with its own completion. IDs need not be consecutive.
    message = b"abcdefghijklmnop"
    cells[24:28] = message[:4]
    publish(4, 7, message[4:])
    submit(again, op=26, level=17)
    head(3)
    if inc:
        submit((10, bid(3, 18)), (6, bid(5)), op=26, length=10)
    else:
        submit((8, bid(3, 2)), (8, bid(5)), op=26, length=10)
    head(7)
    assert client.recv(16, socket.MSG_WAITALL) == message

    publish(7, 11)
    client.sendall(b"12345678")
    submit((12, bid(7, 4)), length=4, options=64 | socket.MSG_PEEK)
    head(10)
    assert cells.raw[56:80] == b"1234@@@@1234@@@@5678@@@@"
    submit((4, bid(10, 4)), options=64 | socket.MSG_TRUNC)
    head(11)
    assert cells.raw[80:84] == b"@@@@" and server.recv(4) == b"5678"

    publish(11, 14)

    def delayed_send():
        time.sleep(0.02)
        client.sendall(b"abcdefgh")

    writer = threading.Thread(target=delayed_send)
    writer.start()
    submit((8, bid(11)), options=0, level=17, length=8)
    writer.join()
    head(13)
    assert cells.raw[88:104] == b"abcd@@@@efgh@@@@"
    # A complete batch with the exact length can request one more
    # send even when there is no remaining buffer.
    submit((4, bid(13, 2)), (-errno.ENOBUFS, 0), length=4, op=26)
    assert client.recv(4) == b"@@@@"
    head(14)
    reg = c.create_string_buffer(struct.pack("=QIHH24x", 0, 0, group, 0))
    syscall(427, q.fd, 23, addr(reg), 1)

    q.push(31, 2, 4, buf=base, length=4, offset=801, buf_index=group)
    q.submit(1, 1)
    assert q.pop() == (2, 0, 0)
    client.sendall(b"12345")
    client.shutdown(socket.SHUT_WR)
    poll = select.poll()
    poll.register(server, select.POLLRDHUP)
    assert poll.poll(1000)[0][1] & select.POLLRDHUP
    submit((5, (801 << 16) | 7), (0, 4), level=18)
    assert cells.raw[:5] == b"12345"
    submit((0, 4))


if __name__ == "__main__":
    policy = sys.argv[1] if len(sys.argv) > 1 else "linux"
    for family, host in ((2, "127.0.0.1"), (10, "::1")):
        for inc in (False, True):
            with socket.socket(family) as listener, socket.socket(family) as client:
                listener.bind((host, 0))
                listener.listen()
                client.connect(listener.getsockname())
                server, _ = listener.accept()
                with server, mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE) as page:
                    q = Ring(16, CQE32 | NO_SQARRAY | SQE128)
                    try:
                        check(q, client, server, page, inc, policy)
                    finally:
                        q.close()
    print("tcp bundles")
