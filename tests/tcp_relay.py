"""Check the private TCP link with a loopback-only service on the host."""

import concurrent.futures
import select
import socket


GUEST = r"""
import errno
import os
import select
import socket
import sys

family, port = map(int, sys.argv[1:3])
gateway, local, loopback = sys.argv[3:6]
target = (gateway, port)


def unix_sockets():
    return {int(line.split()[6]) for line in open("/proc/net/unix").read().splitlines()[1:]}


def counter(direction):
    return int(open("/sys/class/net/eth0/statistics/" + direction + "_bytes").read())


def connect(client):
    client.bind((local, 0))
    address = client.getsockname()
    client.setblocking(False)
    with select.epoll() as poll:
        assert client.connect_ex(target) == errno.EINPROGRESS
        poll.register(client, select.EPOLLOUT)
        assert poll.poll(2) == [(client.fileno(), select.EPOLLOUT)]
    assert client.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0
    assert client.getsockname() == address
    assert client.getpeername()[:2] == target
    client.setblocking(True)


# Both a listener and a connection using the guest link address must stay
# local. The gateway alias always goes through the worker's egress policy.
with socket.socket(family) as listener, socket.socket(family) as client:
    listener.bind((local, 0))
    listener.listen()
    client.connect(listener.getsockname())
    peer, addr = listener.accept()
    with peer:
        assert addr[0] == local and peer.getpeername() == client.getsockname()
        client.sendall(b"local")
        assert peer.recv(5, socket.MSG_WAITALL) == b"local"
with socket.socket(family) as client:
    client.bind((loopback, 0))
    assert client.connect_ex(target) == errno.ENETUNREACH

before = unix_sockets()
tx, rx = counter("tx"), counter("rx")
table = "/proc/net/tcp6" if family == 10 else "/proc/net/tcp"
with socket.socket(family) as stream, socket.socket(family) as other:
    connect(stream)
    other.settimeout(2)
    other.connect(target)
    assert other.getsockname()[0] == local
    for s in (stream, other):
        inode = os.fstat(s.fileno()).st_ino
        row, = [r.split() for r in open(table).read().splitlines()[1:] if int(r.split()[9]) == inode]
        assert int(row[1].split(":")[-1], 16) == s.getsockname()[1]
        assert int(row[2].split(":")[-1], 16) == port
        assert int(row[3], 16) == 1
    assert unix_sockets() <= before
    # A reader waiting on one connection must not prevent the other
    # from completing. A final FIN must follow all the payload bytes.
    for i, s in enumerate((other, stream)):
        payload = bytes([i + 40]) * 196608
        with s.dup() as alias:
            alias.sendall(payload)
            alias.shutdown(socket.SHUT_WR)
        s.setblocking(True)
        assert s.recv(len(payload), socket.MSG_WAITALL) == payload
        assert s.recv(1) == b""
    assert counter("tx") >= tx + 393216
    assert counter("rx") >= rx + 393216

print("external TCP passed")
"""

BLOCKED = r"""
import errno, select, socket, sys

family, port = map(int, sys.argv[1:3])
gateway = sys.argv[3]
with socket.socket(family) as s:
    s.setblocking(False)
    result = s.connect_ex((gateway, port))
    if result == errno.EINPROGRESS:
        assert select.select([], [s], [], 2)[1]
        result = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        assert s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0
    assert result in (errno.ECONNREFUSED, errno.ETIMEDOUT), result
"""


def exercise(case):
    for family, host, gateway, local in ((2, "127.0.0.1", "192.0.2.1", "192.0.2.2"),
                                         (10, "::1", "2001:db8::1", "2001:db8::2")):
        if family == 10 and not socket.has_ipv6:
            continue
        with socket.socket(family) as service:
            service.bind((host, 0))
            service.listen(8)
            service.settimeout(4)
            port = service.getsockname()[1]
            command = ["do", "python3", "-ISB", "-", str(family), str(port), gateway, local, host]
            for opts in ([], ["--host-loopback", "--pause-external-networking"]):
                case.call("--network=sandbox", *opts, *command, stdin=BLOCKED)
                case.assertFalse(select.select([service], [], [], 0)[0])

            def echo():
                first, _ = service.accept()
                with first:
                    second, _ = service.accept()
                    with second:
                        for i, peer in enumerate((second, first)):
                            peer.settimeout(4)
                            data = bytearray()
                            while block := peer.recv(32768):
                                data.extend(block)
                            assert data == bytes([i + 40]) * 196608
                            peer.sendall(data)
                            peer.shutdown(socket.SHUT_WR)

            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                server = pool.submit(echo)
                result = case.call("--network=sandbox", "--host-loopback", "--netlink-diag",
                                   *command, stdin=GUEST)
                server.result(timeout=5)
                case.assertEqual(result, "external TCP passed\n")
