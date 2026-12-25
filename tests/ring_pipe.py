"""Exercise ordinary pipe reads on Linux or bvisor --iouring."""
import ctypes as c
import errno
import fcntl
import mmap
import os
import struct
import sys
import tempfile
import threading
import time

if "Ring" not in globals():
    from uring import Ring, CQE32, NO_SQARRAY, SQE128, addr, syscall


def complete(q, want):
    assert q.submit(1, 1) == 1
    got = q.pop()
    assert got == want, (got, want)


def pipe_reads(layout, guest):
    q = Ring(8, layout)
    rd, wr = os.pipe2(os.O_NONBLOCK)
    before = fcntl.fcntl(rd, fcntl.F_GETFL)
    data = c.create_string_buffer(b"@" * 64)
    ptr = addr(data)
    assert os.write(wr, b"abc") == 3
    q.push(22, 1, rd, buf=ptr, length=16)
    complete(q, (1, 3, 0))
    assert data.raw[:4] == b"abc@"
    q.push(22, 2, rd, buf=ptr, length=0)
    complete(q, (2, 0, 0))
    # Failed copy must leave the bytes for the next read.
    assert os.write(wr, b"defgh") == 5
    q.push(22, 3, rd, buf=0, length=5)
    complete(q, (3, -errno.EFAULT, 0))
    table = (c.c_ulong * 4)(ptr + 8, 2, ptr + 4, 3)
    q.push(1, 4, rd, buf=addr(table), length=2, offset=2**64-1)
    complete(q, (4, 5, 0))
    assert data.raw[:11] == b"abc@fgh@de@"
    q.push(22, 5, wr, buf=ptr, length=1)
    complete(q, (5, -errno.EBADF, 0))
    assert os.write(wr, b"fixed") == 5
    registered = (c.c_ulong * 2)(ptr, 64)
    assert syscall(427, q.fd, 0, addr(registered), 1) == 0
    q.push(4, 6, rd, buf=ptr + 10, length=5)
    complete(q, (6, 5, 0))
    assert data.raw[10:15] == b"fixed"
    assert syscall(427, q.fd, 1, 0, 0) == 0
    # Each SQE must use its own buffer and result even when READV
    # submission has already gathered the batch's vector tables.
    assert os.write(wr, b"abcdefghi") == 9
    for tag in (7, 8):
        q.push(1, tag, rd, buf=addr(table), length=2)
    assert q.submit(2, 2) == 2
    assert (q.pop(), q.pop()) == ((7, 5, 0), (8, 4, 0))
    assert data.raw[4:10] == b"hie@fg"
    assert os.write(wr, b"s") == 1
    q.push(22, 9, rd, buf=ptr, length=3, flags=4)
    q.push(0, 10)
    assert q.submit(2, 2) == 2
    assert sorted([q.pop(), q.pop()]) == [(9, 1, 0), (10, -errno.ECANCELED, 0)]
    if guest:
        q.push(22, 11, rd, buf=ptr, length=4)
        assert q.submit(1) == 1 and q.pop() == (11, -errno.EAGAIN, 0)
        os.write(wr, b"p")
        q.push(22, 12, rd, buf=ptr, length=1)
        q.push(55, 13, rd)
        q.push(23, 14, wr, buf=ptr, length=1)
        assert q.submit(3, 3) == 3
        assert [q.pop() for _ in range(3)] == [(12, 1, 0), (13, -errno.EOPNOTSUPP, 0),
                                                 (14, -errno.EOPNOTSUPP, 0)]
    # A zero requested length takes the entire selected buffer.
    q.push(31, 15, 3, buf=ptr + 20, length=4, offset=10, buf_index=2)
    complete(q, (15, 0, 0))
    assert os.write(wr, b"orange") == 6
    q.push(22, 16, rd, flags=32, buf_index=2)
    complete(q, (16, 4, 10 << 16 | 1))
    q.push(1, 17, rd, flags=32, buf=addr(table), length=1, buf_index=2)
    complete(q, (17, 2, 11 << 16 | 1))
    assert data.raw[20:27] == b"orange@"
    os.close(wr)
    q.push(22, 18, rd, flags=32, buf_index=2)
    complete(q, (18, 0, 12 << 16 | 1))
    q.push(22, 19, rd, buf=ptr, length=4)
    complete(q, (19, 0, 0))
    assert fcntl.fcntl(rd, fcntl.F_GETFL) == before
    os.close(rd)
    q.close()


def pipe_waits(guest):
    q = Ring(8)
    rd, wr = os.pipe()
    data = c.create_string_buffer(b"@" * 64)
    ptr = addr(data)
    table = (c.c_ulong * 4)(ptr, 2, ptr + 8, 2)

    def arm(op, tag, **options):
        q.push(op, tag, rd, **options)
        result = []
        t = threading.Thread(target=lambda: result.append(q.submit(1, 1)), daemon=True)
        t.start()
        until = time.monotonic() + 2
        while q.read(q.sq[0]) != q.read(q.sq[1]) and time.monotonic() < until:
            time.sleep(.001)
        assert q.read(q.sq[0]) == q.read(q.sq[1])
        time.sleep(.01)
        assert t.is_alive() and q.read(q.cq[0]) == q.read(q.cq[1])
        return t, result

    def done(job, expected):
        job[0].join(2)
        assert job[1] == [1], job[1]
        got = q.pop()
        assert got == expected, (got, expected)

    pending = arm(1, 21, buf=addr(table), length=2)
    # Already imported into the supervisor or kernel.
    table[0] = ptr + 16
    os.write(wr, b"test")
    done(pending, (21, 4, 0))
    assert data.raw[:10] == b"te@@@@@@st"
    pending = arm(22, 22, buf=ptr, length=3)
    with os.fdopen(os.dup(rd), "rb") as alias:
        args = c.create_string_buffer(struct.pack("=QiIqqB31x", 22, alias.fileno(), 2 | 16 | 32, -1, -1, 22))
        assert syscall(427, q.fd, 24, addr(args), 1) == 0
    done(pending, (22, -errno.ECANCELED, 0))
    ts = (c.c_long * 2)(0, 20_000_000)
    q.push(22, 23, rd, buf=ptr, length=2, flags=4)
    q.push(15, 24, buf=addr(ts), length=1)
    assert q.submit(2, 2) == 2
    result = sorted([q.pop(), q.pop()])
    assert result == [(23, -errno.ECANCELED, 0), (24, -errno.ETIME, 0)], result
    q.push(31, 25, 1, buf=ptr + 20, length=4, offset=7, buf_index=5)
    complete(q, (25, 0, 0))
    pending = arm(22, 26, flags=32, buf_index=5)
    # A reused descriptor number cannot redirect the operation.
    os.close(rd)
    rd, replacement = os.pipe()
    os.write(replacement, b"no")
    os.write(wr, b"data")
    done(pending, (26, 4, 7 << 16 | 1))
    assert data.raw[20:24] == b"data" and os.read(rd, 2) == b"no"
    os.close(wr)
    if guest:
        pending = arm(22, 27, buf=ptr, length=2)
        q.push(0, 28)
        assert q.submit(1) == 1
        done(pending, (28, 0, 0))
        os.write(replacement, b"ok")
        assert q.submit(0, 1) == 0
        assert q.pop() == (27, -errno.ECANCELED, 0)
        assert data.raw[:2] == b"te" and os.read(rd, 2) == b"ok"
    pending = arm(22, 29, buf=ptr, length=2)
    os.close(replacement)
    done(pending, (29, 0, 0))
    os.close(rd)
    with tempfile.TemporaryDirectory() as temp:
        path = os.path.join(temp, "pipe")
        os.mkfifo(path)
        fifo = os.open(path, os.O_RDWR | os.O_NONBLOCK)
        os.write(fifo, b"abc")
        q.push(22, 30, fifo, buf=ptr, length=4)
        complete(q, (30, 3, 0))
        assert data.raw[:3] == b"abc"
        os.close(fifo)
    q.close()


def selection_waits(user_ring):
    q = Ring(8)
    data = c.create_string_buffer(b"@" * 16)
    rd, wr = os.pipe()
    if user_ring:
        region = mmap.mmap(-1, 4096)
        base = addr(c.c_char.from_buffer(region))
        args = c.create_string_buffer(struct.pack("=QIHH24x", base, 4, 2, 0))
        assert syscall(427, q.fd, 22, addr(args), 1) == 0
        for i in range(4):
            struct.pack_into("=QIH", region, 16*i, addr(data)+4*i, 4, 5+i)
        struct.pack_into("=H", region, 14, 4)
    else:
        q.push(31, 1, 4, buf=addr(data), length=4, offset=5, buf_index=2)
        complete(q, (1, 0, 0))
    q.push(22, 2, rd, flags=32, buf_index=2)
    replies = []
    thread = threading.Thread(target=lambda: replies.append(q.submit(1, 1)), daemon=True)
    thread.start()
    until = time.monotonic() + 2
    while q.read(q.sq[0]) != q.read(q.sq[1]) and time.monotonic() < until:
        time.sleep(.001)
    assert q.read(q.sq[0]) == q.read(q.sq[1])
    time.sleep(.01)
    assert thread.is_alive()
    q.push(14, 3, buf=2)
    assert q.submit(1, 2) == 1
    thread.join(2)
    assert replies == [1]
    flags = 0 if user_ring else (5 << 16 | 1)
    got = sorted((q.pop(), q.pop()))
    assert got == [(2, -errno.ECANCELED, flags), (3, 0, 0)], got
    # Legacy selection reserves the first buffer even across cancellation.
    # User buffer rings defer it until data arrives.
    os.write(wr, b"data")
    q.push(22, 4, rd, flags=32, buf_index=2)
    complete(q, (4, 4, (5 if user_ring else 6) << 16 | 1))
    assert data.raw[:8] == (b"data@@@@" if user_ring else b"@@@@data")
    os.close(rd)
    os.close(wr)
    q.close()
    if user_ring:
        region.close()


if __name__ == "__main__":
    inside = sys.argv[1:] == ["guest"]
    for layout in (0, CQE32 | SQE128 | NO_SQARRAY):
        pipe_reads(layout, inside)
    pipe_waits(inside)
    selection_waits(False)
    selection_waits(True)
    print("pipe reads")
