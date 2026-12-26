"""Datagram ICMP through the ordinary IP descriptor and readiness paths."""
import errno
import fcntl
import os
import select
import socket
import struct
import sys


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(i[0] for i in struct.iter_unpack("!H", data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return 65535 - total


def fails(code, op, *args):
    try:
        op(*args)
    except OSError as error:
        assert error.errno == code, (code, error)
    else:
        raise AssertionError((op, args))


def in_table(sock, protocol):
    inode = str(os.fstat(sock.fileno()).st_ino)
    with open("/proc/net/" + protocol) as rows:
        next(rows)
        return any(row.split()[9] == inode for row in rows)


def exercise(family, proto, loopback, gateway, mode):
    ipv4 = family == socket.AF_INET
    kind, reply = (8, 0) if ipv4 else (128, 129)
    suffix = "" if ipv4 else "6"
    request = bytes([kind, 0, 0, 0, 12, 34, 42, 97]) + b"hello"
    host = gateway if mode == "gateway" else loopback
    with socket.socket(family, socket.SOCK_DGRAM, proto) as ping, select.epoll() as ep:
        ping.settimeout(1)
        assert ping.getsockopt(socket.SOL_SOCKET, socket.SO_PROTOCOL) == proto
        assert ping.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR) == 1
        assert ping.getsockname()[1] == 0
        fails(errno.EDESTADDRREQ, ping.send, request)
        for body in (b"x", bytes(8), bytes([kind, 1]) + bytes(6)):
            fails(errno.EINVAL, ping.sendto, body, (host, 0))
        identifier = ping.getsockname()[1]
        assert identifier and in_table(ping, "icmp" + suffix)
        assert not in_table(ping, "udp" + suffix)
        ep.register(ping, select.EPOLLIN)
        if mode == "paused":
            assert ping.sendto(request, (gateway, 0)) == len(request)
            assert not ep.poll(.04)
        ctl = [(socket.IPPROTO_IP, 7, bytes([1, 1, 1, 0]))] if ipv4 else []
        assert ping.sendmsg([request[:5], request[5:]], ctl, 0, (host, 19)) == len(request)
        assert ep.poll(1) == [(ping.fileno(), select.EPOLLIN)]
        fails(errno.ENOTTY, fcntl.ioctl, ping, 0x541B, b"0000")
        with ping.dup() as alias:
            assert alias.recv(2, socket.MSG_PEEK) == bytes([reply, 0])
        packet, peer = ping.recvfrom(80)
        assert len(packet) == len(request) and peer[:2] == (host, 0)
        assert packet[4:6] == struct.pack("!H", identifier) and packet[6:] == request[6:]
        assert not ep.poll(0)
        ping.connect((host, 4321))
        assert ping.getpeername()[:2] == (host, 4321)
        assert ping.getsockname()[1] == identifier
        pseudo = b""
        if not ipv4:
            local = socket.inet_pton(family, ping.getsockname()[0])
            pseudo = socket.inet_pton(family, host) + local + struct.pack("!II", len(request), proto)
        assert checksum(pseudo + packet) == 0
        assert ping.send(request) == len(request)
        assert ping.recvfrom(80) == (packet, peer)
    with socket.socket(family, socket.SOCK_DGRAM, proto) as first, \
            socket.socket(family, socket.SOCK_DGRAM, proto) as second, \
            socket.socket(family, socket.SOCK_DGRAM) as udp:
        # ICMP identifier and UDP port spaces are independent.
        first.bind((loopback, 8765))
        udp.bind((loopback, 8765))
        second.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
        fails(errno.EADDRINUSE, second.bind, (loopback, 8765))
        second.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        second.bind((loopback, 8765))
        first.sendto(request, (loopback, 0))
        assert select.select([first, second, udp], [], [], 1)[0] == [second]
        assert second.recv(80)[8:] == b"hello"
        udp.sendto(b"udp", udp.getsockname())
        assert select.select([first, second, udp], [], [], 1)[0] == [udp]
        assert udp.recv(80) == b"udp"


exercise(socket.AF_INET, 1, "127.0.0.1", "192.0.2.1", sys.argv[1])
exercise(socket.AF_INET6, 58, "::1", "2001:db8::1", sys.argv[1])
print("ICMP echo passed")
