"""Receive thresholds are per open socket, including queued TCP children."""
import os
import select
import socket


def receive_minimum(sock):
    return sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVLOWAT)


def set_minimum(sock, value):
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVLOWAT, value)


def ready(sock):
    return bool(select.select([sock], [], [], 0)[0])


def test(host, family):
    with socket.socket(family, socket.SOCK_DGRAM) as sock, sock.dup() as other:
        for value, expected in ((-2, 2147483647), (1, 1), (0, 1), (16384, 16384)):
            set_minimum(other, value)
            assert receive_minimum(sock) == expected
        sock.bind((host, 0))
        sock.sendto(b"a", sock.getsockname())
        assert ready(other) and sock.recv(2) == b"a"

    with socket.socket(family) as auto:
        initial = auto.getsockopt(1, socket.SO_RCVBUF)
        maximum = int(open("/proc/sys/net/ipv4/tcp_rmem").read().split()[2])
        target = min(maximum // 2, initial // 2 + 1)
        set_minimum(auto, target)
        assert receive_minimum(auto) == target
        assert auto.getsockopt(1, socket.SO_RCVBUF) == max(initial, 2 * target)
        set_minimum(auto, 0)
        assert receive_minimum(auto) == 1
        assert auto.getsockopt(1, socket.SO_RCVBUF) == max(initial, 2 * target)

    with socket.socket(family) as server, socket.socket(family) as sender:
        server.setsockopt(1, socket.SO_RCVBUF, 4096)
        for value, expected in [(-1, 4096), (0, 1), (4097, 4096), (700, 700)]:
            set_minimum(server, value)
            assert receive_minimum(server) == expected
        server.bind((host, 0))
        server.listen()
        set_minimum(server, 7)
        sender.connect(server.getsockname())
        set_minimum(server, 12)
        receiver, _ = server.accept()
        with receiver, receiver.dup() as alias:
            assert receive_minimum(receiver) == 7
            set_minimum(receiver, -1)
            assert receive_minimum(receiver) == 4096
            set_minimum(receiver, 7)
            assert receive_minimum(server) == 12
            assert receive_minimum(sender) == 1
            sender.sendall(b"abc")
            assert not ready(alias)
            set_minimum(alias, 2)
            assert ready(receiver)
            assert os.read(receiver.fileno(), 3) == b"abc"
            assert receive_minimum(receiver) == 2
            set_minimum(receiver, 0)
            assert receive_minimum(alias) == 1
            sender.sendall(b"x")
            assert select.select([receiver], [], [], 2)[0]
            assert alias.recvmsg(8)[0] == b"x"
            assert receive_minimum(server) == 12
            assert receive_minimum(sender) == 1


for family, host in [(socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")]:
    test(host, family)
