"""Immediate poll must use the IP endpoint even with a readable file."""
import ctypes as c
import errno
import os
import select
import socket
import struct

libc = c.CDLL(None, use_errno=True)
file = os.memfd_create("wake")
IN = select.POLLIN


def ready(sock, expected):
    # The third row requests nothing. Errors and HUP are unconditional.
    always = expected & (select.POLLERR | select.POLLHUP)
    for nr in (7, 271):
        for timed in (False, True):
            rows = (c.c_uint64 * 3)(file | (IN << 32), sock.fileno() | (IN << 32), sock.fileno())
            limit = 500 if timed else 0
            ts = (c.c_long * 2)(0, limit * 1_000_000)
            rc = libc.syscall(nr, rows, len(rows), ts if nr == 271 else limit, 0, 8)
            assert rc == 1 + bool(expected) + bool(always), (nr, rc, c.get_errno())
            assert [v >> 48 for v in rows] == [IN, expected, always], list(rows)
            if nr == 271:
                assert ts[0] == 0
                if timed:
                    assert 0 <= ts[1] < 500_000_000
                else:
                    assert ts[1] == 0


for family, ip in ((socket.AF_INET, '127.0.0.1'), (socket.AF_INET6, '::1')):
    with socket.socket(family) as listener, socket.socket(family) as client:
        ready(client, select.POLLHUP)
        listener.bind((ip, 0))
        listener.listen()
        client.connect(listener.getsockname())
        ready(listener, IN)
        with listener.accept()[0] as peer:
            peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVLOWAT, 4)
            peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, struct.pack('ll', 1, 0))
            for data, expected in ((b'ab', 0), (b'cd', IN)):
                client.sendall(data)
                size = 4 if expected else 2
                assert peer.recvmsg(size, 0, socket.MSG_PEEK | socket.MSG_WAITALL)[0] == b'abcd'[:size]
                ready(peer, expected)
            assert peer.recv(4) == b'abcd'
            ready(peer, 0)
    with socket.socket(family, socket.SOCK_DGRAM) as sender:
        with socket.socket(family, socket.SOCK_DGRAM) as target:
            target.bind((ip, 0))
            sender.connect(target.getsockname())
        sender.send(b'closed')
        ready(sender, select.POLLERR)
        assert sender.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == errno.ECONNREFUSED
        ready(sender, 0)

os.close(file)
print("mixed file polls passed")
