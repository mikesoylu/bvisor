"""A level wakeup can be delivered without consuming an early TCP edge."""
import ctypes as c
import os
import select
import socket
import struct
import threading
import time

lib = c.CDLL(None, use_errno=True)
IN, ET, ONE = select.EPOLLIN, select.EPOLLET, select.EPOLLONESHOT
record = struct.Struct("=IQ")


def wait(group, nr, ms):
    data = (c.c_ubyte * record.size)()
    delay = c.c_long(ms)
    if nr == 441:
        delay = None if ms < 0 else (c.c_long * 2)(ms // 1000, ms % 1000 * 1_000_000)
    count = lib.syscall(nr, group.fileno(), data, 1, delay, None, c.c_long(8))
    assert count in (0, 1), (nr, count, c.get_errno())
    if count:
        mask, user = record.unpack(data)
        assert mask == IN, mask
        return user & 0xffffffff


def exercise(nr, mode, delay):
    reader, writer = os.pipe2(os.O_NONBLOCK)
    counter = os.eventfd(0, os.EFD_NONBLOCK)
    try:
        with socket.socket() as server, socket.socket() as client, select.epoll() as group:
            server.bind(("127.0.0.1", 0))
            server.listen()
            client.connect(server.getsockname())
            with server.accept()[0] as peer:
                peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVLOWAT, 4)
                group.register(reader, IN)
                group.register(peer, IN | mode)
                group.register(counter, IN)
                client.sendall(b"ab")
                if delay > 0:
                    start = time.monotonic()
                    got = wait(group, nr, 25)
                    assert got is None and time.monotonic() - start >= .020, (nr, mode, delay, got)
                # Wake each source independently. Reading neither
                # auxiliary source should acknowledge a TCP edge.
                for expected, send in ((reader, lambda: os.write(writer, b"x")),
                                       (counter, lambda: os.eventfd_write(counter, 9)),
                                       (peer.fileno(), lambda: client.sendall(b"cd"))):
                    thread = threading.Timer(.025, send)
                    thread.start()
                    try:
                        got = wait(group, nr, delay)
                    finally:
                        thread.join()
                    assert got == expected, (nr, mode, delay, got, expected)
                    if expected == reader:
                        assert wait(group, nr, 0) == reader
                        assert os.read(reader, 1) == b"x"
                    elif expected == counter:
                        assert wait(group, nr, 0) == counter
                        assert os.eventfd_read(counter) == 9
                    assert wait(group, nr, 0) is None
                assert peer.recv(4) == b"abcd"
                client.sendall(b"efgh")
                if mode & ONE:
                    assert wait(group, nr, 0) is None
                    group.modify(peer, IN | mode)
                assert wait(group, nr, 1000) == peer.fileno()
                assert peer.recv(4) == b"efgh"
    finally:
        os.close(reader)
        os.close(writer)
        os.close(counter)


for nr in (232, 281, 441):
    for mode in (ET, ONE, ET | ONE):
        for delay in (1500, -1):
            exercise(nr, mode, delay)
print("mixed TCP edges passed")
