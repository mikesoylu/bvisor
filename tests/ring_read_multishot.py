"""Run under Linux or bvisor --iouring with the guest Ring harness."""
import ctypes as c
import errno
import fcntl
import mmap
import os
import socket
import struct
import sys
import threading
import time

if "Ring" not in globals():
    from uring import Ring, CQE32, NO_SQARRAY, SQE128, addr, syscall


def provide(q, group, storage, n, size, first=0):
    q.push(31, 1, n, buf=addr(storage), length=size, offset=first, buf_index=group)
    assert q.submit(1, 1) == 1 and q.pop() == (1, 0, 0)


def arm(q, fd, group, tag=77, offset=0):
    q.push(49, tag, fd, offset=offset, flags=32, buf_index=group)
    assert q.submit(1) == 1


def completion(q, expected):
    assert q.submit(0, 1) == 0
    actual = q.pop()
    assert actual == expected, (actual, expected)


def shot(n, ident):
    return (77, n, ident << 16 | 3)


def cancel(q):
    q.push(14, 5, buf=77)
    assert q.submit(1, 2) == 1
    got = sorted((q.pop(), q.pop()))
    assert got == [(5,0,0), (77,-errno.ECANCELED,0)], got


def pipe_io(layout):
    q = Ring(8, layout)
    data = c.create_string_buffer(b"@" * 64)
    rd, wr = os.pipe()
    original = fcntl.fcntl(rd, fcntl.F_GETFL)
    provide(q, 3, data, 6, 4, 17)
    arm(q, rd, 3)
    assert q.read(q.cq[0]) == q.read(q.cq[1])
    def send():
        time.sleep(.03)
        assert os.write(wr, b"abc") == 3
    thread = threading.Thread(target=send)
    thread.start()
    completion(q, shot(3, 17))
    thread.join()
    assert fcntl.fcntl(rd, fcntl.F_GETFL) == original
    assert data.raw[:4] == b"abc@"
    # The pinned description must outlive reuse of its numeric handle.
    os.close(rd)
    other, write_other = os.pipe()
    assert os.write(write_other, b"other") == 5
    assert os.write(wr, b"defgh") == 5
    completion(q, shot(4, 18))
    completion(q, shot(1, 19))
    assert data.raw[:12] == b"abc@defgh@@@"
    assert os.read(other, 5) == b"other"
    os.close(wr)
    completion(q, (77,0,0))
    assert q.read(q.cq[0]) == q.read(q.cq[1])
    # EOF does not consume a buffer.
    arm(q, other, 3, offset=2**64-1)
    assert os.write(write_other, b"next") == 4
    completion(q, shot(4, 20))
    cancel(q)
    os.close(other)
    os.close(write_other)
    q.close()


def buffer_ring():
    q = Ring(8)
    data = c.create_string_buffer(b"@" * 64)
    region = mmap.mmap(-1, 4096)
    base = addr(c.c_char.from_buffer(region))
    args = c.create_string_buffer(struct.pack("=QIHHII16x", base, 4, 97, 0, 0, 0))
    assert syscall(427, q.fd, 22, addr(args), 1) == 0
    for i in range(2):
        struct.pack_into("=QIH", region, 16*i, addr(data)+8*i, 8, 12+i)
    struct.pack_into("=H", region, 14, 2)
    rd, wr = os.pipe()
    arm(q, rd, 97)
    for i in range(2):
        assert os.write(wr, b"shot") == 4
        completion(q, shot(4, 12+i))
    assert data.raw[:16] == b"shot@@@@shot@@@@"
    assert os.write(wr, b"left") == 4
    completion(q, (77,-errno.ENOBUFS,0))
    assert os.read(rd, 4) == b"left"
    os.close(rd)
    os.close(wr)
    q.close()
    region.close()


def network(mode):
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        with socket.socket(type=kind) as listener, socket.socket(type=kind) as writer:
            listener.bind(("127.0.0.1", 0))
            if kind == socket.SOCK_STREAM:
                listener.listen()
            writer.connect(listener.getsockname())
            reader = listener.accept()[0] if kind == socket.SOCK_STREAM else listener
            data = c.create_string_buffer(128)
            q = Ring(4)
            provide(q, 41, data, 4, 32, 5)
            arm(q, reader.fileno(), 41)
            writer.sendall(b"first")
            if mode == "host":
                completion(q, (77,-errno.EOPNOTSUPP,0))
                assert reader.recv(8) == b"first"
            else:
                completion(q, shot(5, 5))
                writer.sendall(b"second")
                completion(q, shot(6, 6))
                assert data.raw[:5] == b"first" and data.raw[32:38] == b"second"
                if kind == socket.SOCK_STREAM:
                    writer.shutdown(socket.SHUT_WR)
                    completion(q, (77,0,0))
                else:
                    cancel(q)
            reader.close()
            q.close()


def guest_rules():
    q = Ring(2)
    data = c.create_string_buffer(b"@" * 32)
    rd, wr = os.pipe()
    regular = os.memfd_create("plain")
    provide(q, 17, data, 16, 2)
    for fd, opts, err in (
        (rd, {"length": 1}, errno.EINVAL), (rd, {"offset": 1}, errno.ESPIPE),
        (wr, {}, errno.EBADF), (regular, {}, errno.EBADFD),
        (-1, {}, errno.EBADF), (rd, {"op_flags": 4}, errno.EOPNOTSUPP),
    ):
        q.push(49, 90, fd, flags=32, buf_index=17, **opts)
        assert q.submit(1, 1) == 1
        got = q.pop()
        assert got == (90,-err,0), (fd,opts,got)
    arm(q, rd, 17)
    # A poll removal cannot cancel a read with the same tag.
    q.push(7, 15, buf=77)
    assert q.submit(1, 1) == 1 and q.pop() == (15,-errno.ENOENT,0)
    assert os.write(wr,b"0123456789abcdefghij") == 20
    child = os.fork()
    if not child:
        q.push(31, 2, 1, buf=addr(data), length=2, buf_index=17)
        assert q.submit(1, 1) == 1
        assert q.pop() == (2, -errno.EFAULT, 0)
        assert q.read(q.cq[0]) == q.read(q.cq[1])
        assert data.raw[:32] == b"@" * 32
        os._exit(0)
    assert os.waitpid(child,0) == (child,0)
    assert q.submit(0, 1) == 0
    assert q.read(q.cq[1]) - q.read(q.cq[0]) == q.capacity == 4
    assert data.raw[:12] == b"01234567@@@@"
    for i in range(10):
        if i % 4 == 0:
            assert q.submit(0, 1) == 0
        assert q.pop() == shot(2,i)
    assert data.raw[:20] == b"0123456789abcdefghij"
    # Cancel by opcode, then check that no later input is consumed.
    q.push(14, 9, length=49, op_flags=32)
    assert q.submit(1,2) == 1
    assert q.pop() == (77,-errno.ECANCELED,0) and q.pop() == (9,0,0)
    assert os.write(wr,b"safe") == 4
    assert q.submit(0) == 0 and os.read(rd,4) == b"safe"
    for fd in (rd,wr,regular):
        os.close(fd)
    q.close()


mode = sys.argv[1] if len(sys.argv) > 1 else "linux"
if mode == "protected":
    guest_rules()
    print("multishot guards")
    sys.exit(0)
if mode != "host":
    pipe_io(0)
    pipe_io(SQE128 | CQE32 | NO_SQARRAY)
    buffer_ring()
network(mode)
print("multishot reads")
