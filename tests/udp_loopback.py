"""Loopback UDP ABI checks for native Linux and the userspace transport."""
import array
import errno
import fcntl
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
        assert client.send(b"fork") == 4
        child = os.fork()
        if child == 0:
            os._exit(0 if server.recv(8) == b"fork" and server.send(b"child") == 5 else 1)
        assert os.waitpid(child, 0) == (child, 0)
        assert client.recv(5) == b"child"
        server.shutdown(socket.SHUT_WR)
        rejected(lambda: server.send(b"x"), errno.EPIPE)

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

print("UDP loopback passed")
