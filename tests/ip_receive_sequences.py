"""Private TCP recvmmsg with nonblocking tails, aliases and output faults."""
import ctypes as c
import errno
import mmap
import os
import select
import signal
import time
import socket

lib = c.CDLL(None, use_errno=True)
lib.syscall.restype = c.c_long
signal.alarm(25)
now = socket.MSG_DONTWAIT
once = getattr(socket, "MSG_WAITFORONE", 0x10000)
sentinel = 0xfeedface

if globals().get("bulk_alias", False):
    # Activate descriptor tracking before testing a low alias.
    for pipe_end in os.pipe():
        os.close(pipe_end)


def batch(fd, count, flags, data, *, fault=-1, error=0, length=1, timed=False):
    width = max(1, length)
    payload = c.create_string_buffer(b"." * (count * width), count * width)
    vectors = (c.c_ulong * (count * 2))()
    headers = (c.c_ulong * (count * 8))()
    for i in range(count):
        vectors[2*i] = c.addressof(payload) + width*i
        vectors[2*i+1] = length
        headers[8*i+2] = 1 if i == fault else c.addressof(vectors) + 16*i
        headers[8*i+3] = 1
        headers[8*i+7] = sentinel
    timeout = (c.c_long * 2)(3, 0)
    c.set_errno(0)
    # The syscall takes an unsigned int count. Preserve the high word
    # of the real argument through any listener redirection.
    result = lib.syscall(299, fd, headers, c.c_ulong(2**32 + count), flags, timeout if timed else None)
    got = (result, c.get_errno(), headers[7::8], payload.raw)
    assert got[:2] == ((-1, error) if error else (len(data), 0)), got
    assert got[2] == [len(x) for x in data] + [sentinel]*(count-len(data)), got
    assert got[3] == b"".join(x.ljust(width, b".") for x in data).ljust(count*width, b"."), got
    if timed and result > 0:
        assert 0 <= timeout[0] < 3 and 0 <= timeout[1] < 10**9
    return result


def readiness(writer, reader, alias):
    poll = select.poll()
    poll.register(alias, 0)
    with select.epoll() as epoll:
        epoll.register(reader, select.EPOLLIN)
        for by_query in (True, False):
            writer.sendall(b"!")
            batch(reader.fileno(), 2, now, [b"!"], fault=1)
            for _ in range(2):
                assert poll.poll(0) == [(alias.fileno(), select.POLLERR)]
                assert select.select([alias], [], [], 0)[0] == [alias]
                assert epoll.poll(0) == [(reader.fileno(), select.EPOLLERR)]
            if by_query:
                assert alias.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == errno.EFAULT
            else:
                batch(alias.fileno(), 2, now, [], error=errno.EFAULT)
            assert not poll.poll(0) and not epoll.poll(0)
            assert not select.select([reader], [], [], 0)[0]


def pending_io(writer, reader, alias):
    fd = alias.fileno()

    def error():
        writer.sendall(b"!")
        batch(reader.fileno(), 2, now, [b"!"], fault=1)

    def consume(call):
        try:
            value = call()
        except OSError as exc:
            assert exc.errno == errno.EFAULT, (call, exc)
        else:
            raise AssertionError((call.__code__.co_firstlineno, value))
        assert reader.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0

    alias.setblocking(False)
    try:
        # Message I/O reaches Blood on every platform. The notify
        # backend can leave byte I/O on low aliases in the caller.
        calls = (lambda: alias.recvmsg(1), lambda: alias.recvfrom(1),
                 lambda: alias.sendmsg([b"x"]))
        if globals().get("mediated_bytes", True):
            calls += (
                lambda: alias.recv(1),
                lambda: alias.recv(1, socket.MSG_PEEK),
                lambda: os.read(fd, 1),
                lambda: os.readv(fd, [bytearray(1)]),
                lambda: alias.send(b"x", socket.MSG_NOSIGNAL),
                lambda: reader.send(b"x", socket.MSG_NOSIGNAL),
                lambda: os.write(fd, b"x"),
                lambda: os.writev(fd, [b"x"]),
            )
        for call in calls:
            error()
            consume(call)
        if globals().get("bulk_alias", False):
            # The listener must check the live socket even on stdin.
            saved = os.dup(0)
            os.dup2(fd, 0)
            try:
                for call in (lambda: os.read(0, 4096), lambda: os.write(0, bytes(8192))):
                    error()
                    consume(call)
            finally:
                os.dup2(saved, 0)
                os.close(saved)
        error()
        assert os.read(fd, 0) == b"" and os.readv(fd, [bytearray()]) == 0
        assert os.writev(fd, [b""]) == 0
        for flag, expected in [(socket.MSG_ERRQUEUE, errno.EAGAIN), (socket.MSG_OOB, errno.EINVAL)]:
            try:
                alias.recvmsg(1, 0, flag)
            except OSError as exc:
                assert exc.errno == expected
            else:
                raise AssertionError(flag)
        consume(lambda: reader.recvmsg(1, 0, now))
        error()
        # recvmmsg checks sk_err before importing the first msghdr,
        # even for an empty batch. The same error cannot be read twice.
        batch(fd, 0, now, [], error=errno.EFAULT)
        assert reader.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0
    finally:
        alias.setblocking(True)
    writer.sendall(b"!abc")
    batch(fd, 2, now, [b"!"], fault=1)
    assert reader.recv(1) == b"a"
    assert alias.recvmsg(3, 0, socket.MSG_WAITALL)[0] == b"bc"
    consume(lambda: reader.recvmsg(1))
    writer.setblocking(False)
    try:
        assert writer.recv(1) == b""
    except BlockingIOError:
        pass
    finally:
        writer.setblocking(True)


def length_fault(writer, reader):
    # The second msghdr fits in the first page, but its msg_len does
    # not. Linux has transferred both bytes when that store fails.
    size = mmap.PAGESIZE
    with mmap.mmap(-1, 2 * size, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS) as pages:
        base = c.addressof(c.c_char.from_buffer(pages))
        start = base + size - 120
        fields = (c.c_ulong * 16).from_address(start)
        data = c.create_string_buffer(2)
        vectors = (c.c_ulong * 4)(c.addressof(data), 1, c.addressof(data)+1, 1)
        for i in range(2):
            fields[8*i+2] = c.addressof(vectors) + 16*i
            fields[8*i+3] = 1
            fields[8*i+7] = sentinel
        assert lib.mprotect(c.c_void_p(base + size), size, mmap.PROT_READ) == 0
        writer.sendall(b"xyz")
        n = lib.syscall(299, reader.fileno(), c.c_void_p(start), 2, now, None)
        assert (n, data.raw, fields[7], fields[15]) == (1, b"xy", 1, sentinel)
        assert reader.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == errno.EFAULT
        assert reader.recv(3) == b"z"


def blocked_first(writer, reader):
    ready, done = os.pipe()
    child = os.fork()
    if not child:
        os.close(done)
        time.sleep(.05)
        writer.sendall(b"abcd")
        os.read(ready, 1)
        os._exit(0)
    os.close(ready)
    try:
        batch(reader.fileno(), 4, once, [b"ab", b"cd"], length=2)
    finally:
        os.close(done)
        assert os.waitpid(child, 0)[1] == 0


def check(writer, reader):
    with reader.dup() as alias:
        fd = alias.fileno()
        original = reader.fileno()
        for i in range(8):
            slot = fd if i % 2 == 0 else original
            batch(slot, 4, now, [], error=errno.EAGAIN)
            writer.sendall(b"cat")
            batch(slot, 5, now, [b"c", b"a", b"t"])
            assert reader.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0
            writer.sendall(b"dog")
            batch(slot, 3, once | socket.MSG_PEEK, [b"d"]*3)
            batch(slot, 3, once, [b"do", b"g"], length=2)
        writer.sendall(bytes(range(64)))
        batch(fd, 64, now, [bytes([i]) for i in range(64)])
        reader.setsockopt(socket.SOL_SOCKET, socket.SO_RCVLOWAT, 4)
        writer.sendall(b"abcde")
        batch(fd, 4, once, [b"abcd", b"e"], length=4)
        reader.setsockopt(socket.SOL_SOCKET, socket.SO_RCVLOWAT, 1)
        # A bad first vector fails the call. After a published length,
        # the socket keeps the error and the failed entry stays queued.
        for flags, timed in [(now, False), (once, False), (now, True)]:
            writer.sendall(b"abc")
            batch(fd, 3, flags, [], fault=0, error=errno.EFAULT, timed=timed)
            assert reader.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0
            batch(fd, 3, flags, [b"a"], fault=1, timed=timed)
            assert reader.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == errno.EFAULT
            assert alias.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0
            batch(original, 3, flags, [b"b"], fault=1, timed=timed)
            batch(fd, 3, now, [], error=errno.EFAULT)
            batch(original, 3, now, [b"c"])
        readiness(writer, reader, alias)
        pending_io(writer, reader, alias)
        length_fault(writer, reader)
        blocked_first(writer, reader)
        writer.sendall(b"!")
        writer.shutdown(socket.SHUT_WR)
        batch(fd, 2, now, [b"!"], fault=1)
        assert reader.recv(1) == b""
        assert reader.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == errno.EFAULT
        batch(fd, 4, now, [b""]*4)
        batch(original, 4, once, [b""]*4)


for family, address in [(socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")]:
    with socket.socket(family) as server, socket.socket(family) as client:
        server.bind((address, 0))
        server.listen()
        client.connect(server.getsockname())
        with server.accept()[0] as peer:
            check(client, peer)
            check(peer, client)
print("TCP receive sequences passed")
