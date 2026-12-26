"""Loopback UDP ABI checks for native Linux and the userspace transport."""
import array
import ctypes
import errno
import fcntl
import mmap
import os
import select
import socket
import struct
import termios

S = socket.SOL_SOCKET


def rejected(op, error):
    try:
        op()
    except OSError as exc:
        assert exc.errno == error, (exc, error)
    else:
        raise AssertionError(error)


def available(s):
    n = array.array("I", [0])
    fcntl.ioctl(s, termios.FIONREAD, n, True)
    return n[0]


def udp(family):
    return socket.socket(family, socket.SOCK_DGRAM | socket.SOCK_NONBLOCK, 17)


for family, host in ((2, "127.0.0.1"), (10, "::1")):
    with udp(family) as server, udp(family) as client, select.epoll() as event:
        assert not os.get_inheritable(server.fileno())
        assert not os.get_blocking(server.fileno())
        assert server.getsockopt(S, socket.SO_TYPE) == socket.SOCK_DGRAM
        assert server.getsockopt(S, socket.SO_DOMAIN) == family
        assert server.getsockopt(S, socket.SO_PROTOCOL) == 17
        assert server.getsockopt(S, socket.SO_PEERCRED, 12) == struct.pack("iii", 0, -1, -1)
        assert server.getsockname()[1] == 0
        rejected(server.getpeername, errno.ENOTCONN)
        with udp(family) as unconnected:
            rejected(lambda: unconnected.send(b"unconnected"), errno.EDESTADDRREQ)
            assert unconnected.getsockname()[1] != 0
        server.bind((host, 0))
        dst = server.getsockname()
        assert dst[0] == host and dst[1]
        with udp(family) as other:
            rejected(lambda: other.bind(dst), errno.EADDRINUSE)
        event.register(server, select.EPOLLIN)
        assert not event.poll(0)
        assert select.select([server], [client], [], 0) == ([], [client], [])
        client.connect(dst)
        src = client.getsockname()
        assert src[0] == host and src[1] and client.getpeername() == dst
        assert os.writev(client.fileno(), [b"he", b"llo"]) == 5
        assert os.write(client.fileno(), b"next") == 4
        assert event.poll(1) == [(server.fileno(), select.EPOLLIN)]
        assert available(server) == 5
        with server.dup() as alias:
            assert alias.recvfrom(2, socket.MSG_PEEK) == (b"he", src)
            assert available(alias) == 5
            a, b = bytearray(1), bytearray(4)
            assert os.readv(alias.fileno(), [a, b]) == 5 and a + b == b"hello"
        assert available(server) == 4
        assert os.read(server.fileno(), 8) == b"next"
        assert available(server) == 0 and not event.poll(0)
        rejected(lambda: server.recv(10), errno.EAGAIN)
        server.connect(src)
        with udp(family) as other:
            other.sendto(b"wrong sender", dst)
            assert not event.poll(0)
        assert client.send(b"") == 0
        assert select.select([server], [], [], 1)[0] == [server]
        assert server.recv(32) == b"" and not event.poll(0)
        assert client.send(b"x" * 65507) == 65507
        assert available(server) == 65507
        assert server.recv(65535) == b"x" * 65507
        vectors = [bytes([i % 256]) for i in range(1024)]
        assert client.sendmsg(vectors) == len(vectors)
        buffers = [bytearray(1) for _ in vectors]
        n, extra, flags, peer = server.recvmsg_into(buffers)
        assert (n, extra, flags, peer) == (len(vectors), [], 0, src)
        assert b"".join(buffers) == b"".join(vectors)
        # Keep all UIO_MAXIOV slots available to the caller even when
        # the destination also needs copying. Empty parts add no data.
        for parts in (vectors, vectors[:-1], [b"", b"peer", b"", b"01"]):
            expected = b"".join(parts)
            assert client.sendmsg(parts, [], 0, dst) == len(expected)
            assert server.recvfrom(2048) == (expected, src)
        rejected(lambda: client.sendmsg(vectors + [b"x"]), errno.EMSGSIZE)
        rejected(lambda: client.sendmsg([bytes(60000), bytes(6000)]), errno.EMSGSIZE)
        assert not event.poll(0)
        assert client.send(b"fork") == 4
        child = os.fork()
        if child == 0:
            os._exit(0 if server.recv(8) == b"fork" and server.send(b"child") == 5 else 1)
        assert os.waitpid(child, 0) == (child, 0)
        assert client.recv(5) == b"child"
        server.shutdown(socket.SHUT_WR)
        rejected(lambda: server.send(b"x"), errno.EPIPE)

    # A half-closed socket keeps queued data, reports EOF repeatedly to
    # blocking calls, and can still receive new datagrams after SHUT_RD.
    with udp(family) as receiver, udp(family) as sender:
        receiver.bind((host, 0))
        sender.connect(receiver.getsockname())
        receiver.connect(sender.getsockname())
        sender.send(b"before")
        receiver.shutdown(socket.SHUT_RD)
        assert receiver.recv(8) == b"before"
        rejected(lambda: receiver.recv(8), errno.EAGAIN)
        receiver.setblocking(True)
        for _ in range(2):
            assert select.select([receiver], [], [], 0)[0] == [receiver]
            assert receiver.recvfrom(8) == (b"", None)
        sender.send(b"after")
        assert receiver.recv(8) == b"after"
        assert receiver.recvmsg(8, 64) == (b"", [], 0, None)

    # A traffic error is independent of SO_ERROR and the data queue.
    level, key, report = (0, 11, (2, 3, 3)) if family == 2 else (41, 25, (3, 1, 4))
    with udp(family) as client:
        client.bind((host, 0))
        with udp(family) as unused:
            unused.bind((host, 0))
            destination = unused.getsockname()
        client.connect(destination)
        client.setsockopt(level, key, 1)
        errors = select.poll()
        errors.register(client, select.POLLERR)
        for i in range(2):
            assert client.send(b"payload") == 7
            assert errors.poll(1000) == [(client.fileno(), select.POLLERR)]
            if i == 0:
                assert client.getsockopt(S, socket.SO_ERROR) == errno.ECONNREFUSED
                assert errors.poll(0) == [(client.fileno(), select.POLLERR)]
            body, control, flags, address = client.recvmsg(16, 128, socket.MSG_ERRQUEUE)
            assert (body, flags, address) == (b"payload", socket.MSG_ERRQUEUE, destination)
            assert client.getsockopt(S, socket.SO_ERROR) == 0
            (kind, tag, info), = control
            assert (kind, tag) == (level, key)
            assert struct.unpack_from("=IBBB", info) == (errno.ECONNREFUSED,) + report
            assert info[16:] == (struct.pack("H", family) + bytes(6 if level else 2) +
                                 socket.inet_pton(family, host) + bytes(4 if level else 8))
            rejected(lambda: client.recvmsg(8, 128, socket.MSG_ERRQUEUE), errno.EAGAIN)
            assert not errors.poll(0)
            assert not select.select([client], [], [], 0)[0]
        client.send(b"clear")
        assert client.getsockopt(S, socket.SO_ERROR) == errno.ECONNREFUSED
        client.setsockopt(level, key, 0)
        rejected(lambda: client.recvmsg(8, 128, socket.MSG_ERRQUEUE), errno.EAGAIN)

    # Preserve ppoll descriptor fields, including ignored slots and masks.
    with udp(family) as receiver, udp(family) as sender:
        receiver.bind((host, 0))
        sender.connect(receiver.getsockname())
        native = ctypes.CDLL(None, use_errno=True)
        read = (ctypes.c_int * 6)(-1, 0x10001, receiver.fileno(), 1, sender.fileno(), 1)
        timespec = (ctypes.c_long * 2)(0, 0)
        assert native.ppoll(read, 3, timespec, None) == 0
        assert tuple(read) == (-1, 1, receiver.fileno(), 1, sender.fileno(), 1)
        sender.send(b"ready")
        assert native.ppoll(read, 3, timespec, None) == 1
        assert tuple(read) == (-1, 1, receiver.fileno(), 0x10001, sender.fileno(), 1)
        mask = (ctypes.c_ulong * 16)()
        assert native.ppoll(read, 3, timespec, mask) == 1
        assert receiver.recv(16) == b"ready"
        rd, wr = os.pipe()
        try:
            polls = select.poll()
            polls.register(rd, select.POLLIN)
            polls.register(receiver, select.POLLIN)
            os.write(wr, b"file")
            assert polls.poll(1000) == [(rd, select.POLLIN)]
        finally:
            os.close(rd)
            os.close(wr)

    # Closing the last alias releases even a fully shut-down endpoint.
    # A half-close must retain its port and report only the requested bits.
    with select.epoll() as events, udp(family) as endpoint, udp(family) as competitor:
        endpoint.bind((host, 0))
        if family == 10:
            assert endpoint.getsockopt(41, socket.IPV6_V6ONLY) == 1
        address = endpoint.getsockname()
        endpoint.connect(address)
        with endpoint.dup() as alias:
            endpoint.close()
            events.register(alias, select.EPOLLRDHUP)
            alias.shutdown(socket.SHUT_RD)
            assert events.poll(0) == [(alias.fileno(), select.EPOLLRDHUP)]
            alias.shutdown(socket.SHUT_WR)
            assert events.poll(0) == [(alias.fileno(), select.EPOLLRDHUP | select.EPOLLHUP)]
            alias.shutdown(socket.SHUT_RDWR)
            rejected(lambda: competitor.bind(address), errno.EADDRINUSE)
        competitor.bind(address)

    # Bursts of packets retain FIFO order and MSG_PEEK does not drain.
    with udp(family) as receiver, udp(family) as sender:
        receiver.bind((host, 0))
        sender.connect(receiver.getsockname())
        for i in range(48):
            assert sender.send(bytes([i]) * i) == i
        for i in range(48):
            assert available(receiver) == i
            assert receiver.recv(64, socket.MSG_PEEK) == bytes([i]) * i
            assert receiver.recv(64) == bytes([i]) * i
        assert not select.select([receiver], [], [], 0)[0]

with udp(10) as receiver, udp(2) as sender:
    receiver.setsockopt(41, socket.IPV6_V6ONLY, 0)
    receiver.bind(("::", 0))
    address = ("127.0.0.1", receiver.getsockname()[1])
    rejected(lambda: sender.bind(address), errno.EADDRINUSE)
    sender.bind(("127.0.0.1", 0))
    sender.sendto(b"dual", address)
    data, peer = receiver.recvfrom(10)
    assert data == b"dual" and peer[:2] == ("::ffff:127.0.0.1", sender.getsockname()[1])
    receiver.sendto(b"response", peer)
    assert sender.recvfrom(10) == (b"response", address)

with udp(10) as receiver, udp(2) as sender:
    receiver.setsockopt(41, socket.IPV6_V6ONLY, 1)
    receiver.bind(("::", 0))
    sender.bind(("127.0.0.1", receiver.getsockname()[1]))

# A synchronous datagram crossing a mapping boundary must honor both
# VMAs. A failed peek preserves the datagram for the subsequent read.
with udp(2) as receiver, udp(2) as sender, mmap.mmap(-1, 8192) as area:
    receiver.bind(("127.0.0.1", 0))
    sender.connect(receiver.getsockname())
    payload = bytes(range(256)) * 19
    sender.send(payload)
    target = ctypes.addressof(ctypes.c_char.from_buffer(area)) + 123
    native = ctypes.CDLL(None, use_errno=True)
    assert native.mprotect(ctypes.c_void_p(target - 123 + 4096), 4096, mmap.PROT_READ) == 0
    assert native.recv(receiver.fileno(), ctypes.c_void_p(target), len(payload), socket.MSG_PEEK) == -1
    assert ctypes.get_errno() == errno.EFAULT
    assert native.mprotect(ctypes.c_void_p(target - 123 + 4096), 4096, mmap.PROT_READ | mmap.PROT_WRITE) == 0
    assert native.read(receiver.fileno(), ctypes.c_void_p(target), len(payload)) == len(payload)
    assert area[123:123+len(payload)] == payload
    assert not select.select([receiver], [], [], 0)[0]
    # A partial named send must neither deliver a prefix nor replace
    # an earlier name error with the later payload fault.
    second = ctypes.c_void_p(target - 123 + 4096)
    assert native.mprotect(second, 4096, 0) == 0
    address = struct.pack("H", 2) + struct.pack("!H4s8x", receiver.getsockname()[1], socket.inet_aton("127.0.0.1"))
    for length, error in ((16, errno.EFAULT), (3, errno.EINVAL)):
        assert native.sendto(sender.fileno(), ctypes.c_void_p(target), len(payload), 0, address, length) == -1
        assert ctypes.get_errno() == error
    assert not select.select([receiver], [], [], 0)[0]
    assert native.mprotect(second, 4096, mmap.PROT_READ | mmap.PROT_WRITE) == 0
    assert native.sendto(sender.fileno(), ctypes.c_void_p(target), len(payload), 0, address, 16) == len(payload)
    assert receiver.recv(len(payload)) == payload

# A blocked reader's buffer can belong to a different address space.
# Exchange empty, single-page and large records across aliases in both
# directions. SO_RCVTIMEO bounds a missing reply on either side.
with udp(2) as listener, udp(2) as client:
    listener.bind(("127.0.0.1", 0))
    client.connect(listener.getsockname())
    for sock in (listener, client):
        sock.setblocking(True)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, struct.pack("ll", 2, 0))
    child = os.fork()
    if child == 0:
        status = 1
        try:
            client.close()
            for i in range(96):
                parts = bytearray(7), bytearray(8192)
                n, _, flags, address = listener.recvmsg_into(parts)
                assert not flags
                body = bytes(parts[0] + parts[1])[:n]
                assert body == bytes([i]) * (0, 31, 4096, 6001)[i % 4]
                assert listener.sendto(body, address) == n
            status = 0
        finally:
            os._exit(status)
    listener.close()
    with client.dup() as alias:
        for i in range(96):
            body = bytes([i]) * (0, 31, 4096, 6001)[i % 4]
            assert client.send(body) == len(body)
            assert alias.recv(8192, socket.MSG_PEEK) == body
            assert client.recv(8192) == body
    assert os.waitpid(child, 0)[1] == 0

print("UDP loopback passed")
