"""Repeated socket flag lookups must not retain or consume the socket."""
import fcntl
import os
import select
import socket
import threading


def verify(slot, value):
    for _ in range(6):
        assert fcntl.fcntl(slot, fcntl.F_GETFD) == value
        assert fcntl.fcntl(slot, fcntl.F_SETFD, value) == 0


def flip(slot, bit):
    fcntl.fcntl(slot, fcntl.F_SETFD, bit)


for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM, socket.SOCK_SEQPACKET):
    with socket.socketpair(type=kind)[0] as temp:
        verify(temp.fileno(), 1)
    left, right = socket.socketpair(type=kind)
    with left, right:
        fd = left.fileno()
        verify(fd, 1)
        copy = fcntl.fcntl(fd, fcntl.F_DUPFD, 12)
        verify(copy, 0)
        right.send(b"abc")
        with select.epoll() as ep:
            ep.register(fd, select.EPOLLIN)
            verify(fd, 1)
            verify(copy, 0)
            assert ep.poll(0) == [(fd, select.EPOLLIN)]
            assert left.recv(3) == b"abc" and not ep.poll(0)
        child = os.fork()
        if child == 0:
            flip(fd, 0)
            flip(copy, 1)
            verify(fd, 0)
            verify(copy, 1)
            os._exit(0)
        assert os.waitpid(child, 0) == (child, 0)
        verify(fd, 1)
        verify(copy, 0)
        worker = threading.Thread(target=flip, args=(copy, 1))
        worker.start()
        worker.join()
        verify(copy, 1)
        left.close()
        fresh, peer = socket.socketpair()
        with fresh, peer:
            assert fresh.fileno() == fd
            flip(fd, 0)
            verify(fd, 0)
            verify(copy, 1)
            os.close(copy)
            if kind != socket.SOCK_DGRAM:
                right.setblocking(False)
                assert right.recv(1) == b""
            fresh.send(b"a")
            assert peer.recv(1) == b"a"

for family in (socket.AF_INET, socket.AF_INET6):
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        with socket.socket(family, kind) as endpoint:
            fd = endpoint.fileno()
            verify(fd, 1)
            flip(fd, 0)
            verify(fd, 0)

print("socket flags passed")
