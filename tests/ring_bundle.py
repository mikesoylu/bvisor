"""Compare io_uring UDP buffer bundles, including wrap and incremental slots."""
import ctypes as c
import errno
import mmap
import socket
import struct
import sys
import threading
import time

if "Ring" not in globals():
    from uring import CQE32, NO_SQARRAY, SQE128, Ring, addr, syscall


def bundles(family, host, incremental, guest, external):
    ring = Ring(8, CQE32 | NO_SQARRAY | SQE128)
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.bind((host, 0))
    sock.connect(sock.getsockname())
    group = 37
    dest = c.create_string_buffer(64)
    memory = mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE)
    base = addr(c.c_char.from_buffer(memory))
    registration = c.create_string_buffer(struct.pack("=QIHH24x", base, 4, group, 2 * incremental))
    syscall(427, ring.fd, 22, addr(registration), 1)

    def head():
        answer = (c.c_uint32 * 10)(group, 999)
        syscall(427, ring.fd, 26, addr(answer), 1)
        return answer[1]

    def publish(start, end, size=4):
        for i in range(start, end):
            j = i % 4
            struct.pack_into("=QIH", memory, 16*j, addr(dest)+j*8, size, 100+i*2)
        struct.pack_into("=H", memory, 14, end)

    def result(length, *expected, flags=64, mode=16, op=27, sqflags=32):
        ring.push(op, 87, sock.fileno(), length=length, flags=sqflags,
                  ioprio=mode, op_flags=flags, buf_index=group)
        assert ring.submit(1, 1) == 1
        for code, bits in expected:
            got = ring.pop()
            assert got == (87, code, bits), (got, expected, head())
        assert ring.read(ring.cq[0]) == ring.read(ring.cq[1])

    def flag(i, more=False):
        return ((100+i*2) << 16) | (17 if more else 1)

    try:
        if external:
            result(16, (-errno.EOPNOTSUPP, 0))
            return
        result(16, (-errno.ENOBUFS, 0))
        publish(0, 4)
        result(16, (-errno.EAGAIN, 0))
        sock.send(b'')
        result(16, (0, 0))
        assert head() == 0
        sock.send(b'ABCDEFGHIJKL')
        result(12, (-errno.EAGAIN, 0), mode=17)
        assert head() == 0
        result(12, (12, flag(0)))
        assert head() == 3
        assert dest.raw[:24] == b'ABCD\0\0\0\0EFGH\0\0\0\0IJKL\0\0\0\0'
        publish(4, 7)
        # The selected buffers cross the descriptor ring boundary.
        sock.send(b'world!')
        result(16, (6, flag(3, incremental)))
        assert dest.raw[24:28] == b'worl' and dest.raw[:4] == b'd!CD'
        assert head() == (4 if incremental else 5)
        if incremental:
            assert struct.unpack_from("=QIH", memory) == (addr(dest)+2, 2, 108)
            sock.send(b'xy')
            result(2, (2, flag(4)))
            assert dest.raw[:4] == b'd!xy' and head() == 5

        # Report the original size while advancing by the copied bytes.
        sock.send(b"abcdefghijklmnopq")
        result(16, (17, flag(5)), flags=64 | socket.MSG_TRUNC | socket.MSG_PEEK)
        assert dest.raw[8:12] == b'abcd' and dest.raw[16:20] == b'efgh'
        assert head() == 7 and sock.recv(32) == b"abcdefghijklmnopq"
        publish(7, 11)
        sock.send(b'0123456789')
        n = 10 if incremental else 8
        result(10, (n, flag(7, incremental)))
        assert head() == 9
        if incremental:
            assert dest.raw[8:12] == b'89cd'
            sock.send(b'AB')
            result(2, (2, flag(9)))
        else:
            sock.send(b'ABCD')
            result(4, (4, flag(9)))
        assert head() == 10

        publish(11, 14)
        # POLL_FIRST must retain the group until the matching enter wakes.
        def later():
            time.sleep(.03)
            sock.send(b'12345678')
        thread = threading.Thread(target=later)
        thread.start()
        try:
            result(8, (8, flag(10)), flags=0, mode=17)
        finally:
            thread.join()
        assert head() == 12 and dest.raw[16:20] == b'1234' and dest.raw[24:28] == b'5678'
        if guest:
            result(8, (-errno.EINVAL, 0), sqflags=0)
            result(8, (-errno.EINVAL, 0), op=10)
            struct.pack_into("=H", memory, 14, 17)
            sock.send(b'original')
            result(8, (-errno.EINVAL, 0))
            assert head() == 12 and sock.recv(32) == b'original'
    finally:
        ring.close()
        memory.close()
        sock.close()


def send_bundles(family, host, incremental, guest, external):
    q = Ring(8)
    s = socket.socket(family, socket.SOCK_DGRAM)
    s.bind((host, 0))
    s.connect(s.getsockname())
    group = 593
    target = c.create_string_buffer(b"ABCD----EFGH----IJKL----MNOP----")
    memory = mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE)
    base = addr(c.c_char.from_buffer(memory))

    def entry(i):
        slot = i % 4
        struct.pack_into("=QIH", memory, slot*16, addr(target)+slot*8, 4, i+501)

    def publish(n):
        struct.pack_into("=H", memory, 14, n)

    def head():
        response = (c.c_uint32 * 10)(group)
        syscall(427, q.fd, 26, addr(response), 1)
        return response[1]

    def issue(length, *want, mode=16, op=26, **kw):
        q.push(op, 99, s.fileno(), length=length, flags=32, buf_index=group, op_flags=64, ioprio=mode, **kw)
        assert q.submit(1, 1) == 1
        for value, flags in want:
            actual = q.pop()
            assert actual == (99, value, flags), (actual, want)
        assert q.read(q.cq[0]) == q.read(q.cq[1])

    def bid(i):
        return (501+i) << 16 | 1

    try:
        if external:
            issue(0, (-errno.EOPNOTSUPP, 0))
            return
        assert q.features & (1 << 14)
        reg = c.create_string_buffer(struct.pack("=QIHH24x", base, 4, group, 2 * incremental))
        syscall(427, q.fd, 22, addr(reg), 1)
        for i in range(4):
            entry(i)
        publish(4)
        issue(0, (-errno.EAGAIN, 0), mode=17)
        assert head() == 0
        if incremental:
            issue(10, (10, bid(0)|18), (6, bid(2)))
            assert s.recv(32) == b'ABCDEFGHIJ' and s.recv(32) == b'KLMNOP'
        else:
            issue(10, (8, bid(0)|2), (8, bid(2)))
            assert s.recv(32) == b'ABCDEFGH' and s.recv(32) == b'IJKLMNOP'
        assert head() == 4
        for i in range(4,7):
            entry(i)
        publish(7)
        issue(0, (12, bid(4)))
        assert head() == 7 and s.recv(32) == b'ABCDEFGHIJKL'
        for i in range(7,11):
            entry(i)
        publish(11)
        name = struct.pack("=H", family) + struct.pack("!H", s.getsockname()[1])
        name += socket.inet_pton(family, host) + bytes(8) if family == 2 else bytes(4) + socket.inet_pton(family, host) + bytes(4)
        peer = c.create_string_buffer(name)
        issue(32, (16, bid(7)), offset=addr(peer), file_index=len(name))
        assert s.recv(32) == b'MNOPABCDEFGHIJKL' and head() == 11
        issue(0, (-errno.ENOBUFS, 0))
        for i in range(11,13):
            entry(i)
        publish(13)
        issue(8, (8, bid(11)|2), (-errno.ENOBUFS, 0))
        assert head() == 13 and s.recv(32) == b'MNOPABCD'
        if guest:
            entry(13)
            struct.pack_into("=QIH", memory, 32, 1, 4, 555)
            publish(15)
            issue(0, (-errno.EFAULT, bid(13)))
            assert head() == 15
            try:
                s.recv(32, socket.MSG_DONTWAIT)
                raise AssertionError("sent incomplete datagram")
            except BlockingIOError:
                pass
        reg = c.create_string_buffer(struct.pack("=QIHH24x", 0, 0, group, 0))
        syscall(427, q.fd, 23, addr(reg), 1)

        def provide():
            q.push(31, 3, 3, offset=501, buf=addr(target), length=4, buf_index=group)
            assert q.submit(1, 1) == 1 and q.pop() == (3,0,0)

        provide()
        issue(0, (4, bid(0)|2), (4, bid(1)|2), (4, bid(2)))
        provide()
        issue(0, (4, bid(0)|2), (4, bid(1)|2), (4, bid(2)), mode=18, op=27)
        assert target.raw[:12] == b'ABCD----EFGH'
    finally:
        q.close()
        s.close()
        memory.close()


def bundle_edges(family, host):
    with socket.socket(family, socket.SOCK_DGRAM) as s, mmap.mmap(-1, 8192, flags=mmap.MAP_PRIVATE) as memory:
        s.bind((host, 0))
        s.connect(s.getsockname())
        target = c.create_string_buffer(1024)
        group = 5
        base = addr(c.c_char.from_buffer(memory))
        for kind in ("multi", "missing", "first", "inside", "trailing", "large"):
            for op in ((27,) if kind == "multi" else (26, 27)):
                q = Ring(8)
                try:
                    size = 1 if kind == "large" else 4
                    count = 512 if kind == "large" else 4
                    if kind != "missing":
                        target.raw = b'.'*1024
                        for i in range(count):
                            n = 0 if i == {"first": 0, "inside": 1, "trailing": 3}.get(kind) else size
                            struct.pack_into("=QIH", memory, i*16, addr(target)+i*size, n, i+9)
                        struct.pack_into("=H", memory, 14, count)
                        reg = c.create_string_buffer(struct.pack("=QIHH24x", base, count, group, 0))
                        syscall(427, q.fd, 22, addr(reg), 1)
                    if kind == "multi":
                        for i in range(4):
                            s.send(bytes([65+i])*4)
                    elif op == 27:
                        s.send(b'a'*512)
                    q.push(op, 8, s.fileno(), length=0 if kind == "multi" else 512,
                           flags=32, buf_index=group, op_flags=64, ioprio=18 if kind == "multi" else 16)
                    assert q.submit(1, 1) == 1
                    prefix = 9 << 16 | 1
                    if kind in ("missing", "first"):
                        error = errno.ENOENT if kind == "missing" else errno.ENOBUFS
                        expected = [(-error, 0)]
                        used = 0
                        if op == 27:
                            assert s.recv(512) == b'a'*512
                    elif kind == "multi":
                        expected = [(4, ((i+9) << 16) | (3 if i < 3 else 1)) for i in range(4)]
                        used = 4
                        assert target.raw[:16] == b'AAAABBBBCCCCDDDD'
                    elif kind == "large":
                        expected = [(256, prefix)]
                        used = 256
                        if op == 26:
                            expected = [(256, prefix | 2), (256, prefix + (256 << 16))]
                            used = 512
                            for _ in range(2):
                                assert s.recv(512) == b'.'*256
                        else:
                            assert target.raw[:257] == b'a'*256 + b'.'
                    else:
                        expected = [(12, prefix)]
                        used = 3 if op == 27 and kind == "trailing" else 4
                        if op == 26:
                            assert s.recv(512) == b'.'*12
                        else:
                            assert target.raw[:16] == (b'aaaa....aaaaaaaa' if kind == "inside" else b'aaaaaaaaaaaa....')
                    for code, flags in expected:
                        actual = q.pop()
                        assert actual == (8, code, flags), (kind, op, actual, expected)
                    assert q.read(q.cq[0]) == q.read(q.cq[1])
                    if kind != "missing":
                        answer = (c.c_uint32 * 10)(group)
                        syscall(427, q.fd, 26, addr(answer), 1)
                        assert answer[1] == used, (kind, op, answer[1], used)
                finally:
                    q.close()


for family, host in [(socket.AF_INET, '127.0.0.1'), (socket.AF_INET6, '::1')]:
    if sys.argv[1:] != ["host"]:
        bundle_edges(family, host)
    for incremental in (False, True):
        bundles(family, host, incremental, sys.argv[1:] == ["guest"], sys.argv[1:] == ["host"])
        send_bundles(family, host, incremental, sys.argv[1:] == ["guest"], sys.argv[1:] == ["host"])
print("udp bundles")
