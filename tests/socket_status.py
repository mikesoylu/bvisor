"""Verify status flags on private IP sockets, their aliases and replacement slots."""

import ctypes
import errno
import fcntl
import os
import signal
import socket

lib = ctypes.CDLL(None, use_errno=True)
nonblock = os.O_NONBLOCK
append = os.O_APPEND


def get(fd):
    return fcntl.fcntl(fd, fcntl.F_GETFL) & (nonblock | append)


def set_mode(fd, value):
    word = ctypes.c_int(value)
    assert lib.ioctl(fd, 0x5421, ctypes.byref(word)) == 0


def flags(sock):
    fd = sock.fileno()
    other = os.dup(fd)
    try:
        assert get(other) == 0
        fcntl.fcntl(other, fcntl.F_SETFL, os.O_RDWR | append | nonblock)
        assert get(fd) == append | nonblock
        set_mode(fd, 0)
        assert get(other) == append
        set_mode(other, -1)
        assert get(fd) == append | nonblock
        assert lib.ioctl(fd, 0x5421, 1) == -1 and ctypes.get_errno() == errno.EFAULT
        assert get(other) == append | nonblock
        try:
            fcntl.fcntl(other, fcntl.F_SETFL, os.O_DIRECT)
        except OSError as exc:
            assert exc.errno == errno.EINVAL
        else:
            raise AssertionError("socket accepted O_DIRECT")
        assert get(fd) == append | nonblock
        fcntl.fcntl(fd, fcntl.F_SETFL, 0)
        assert get(other) == 0
    finally:
        os.close(other)


def replacement(sock):
    fd = sock.fileno()
    local, peer = socket.socketpair()
    with local, peer:
        slot = os.dup(local.fileno())
        os.dup2(fd, slot)
        try:
            set_mode(slot, 1)
            assert get(fd) == nonblock
            os.dup2(local.fileno(), slot)
            set_mode(slot, 0)
            assert get(fd) == nonblock and not get(local)
        finally:
            os.close(slot)
    set_mode(fd, 0)


def family_flags(family, ip):
    with socket.socket(family, socket.SOCK_DGRAM) as packet:
        flags(packet)
        packet.bind((ip, 0))
        set_mode(packet.fileno(), 1)
        try:
            packet.recv(1)
        except BlockingIOError:
            pass
        else:
            raise AssertionError("expected EAGAIN on an empty datagram socket")
        set_mode(packet.fileno(), 0)
        flags(packet)
    with socket.socket(family) as listener, socket.socket(family) as client:
        flags(listener)
        listener.bind((ip, 0))
        listener.listen()
        flags(listener)
        client.connect(listener.getsockname())
        peer, _ = listener.accept()
        with peer:
            flags(client)
            flags(peer)
            replacement(peer)
            pid = os.fork()
            if pid == 0:
                set_mode(client.fileno(), 1)
                os._exit(0)
            assert os.waitpid(pid, 0) == (pid, 0)
            assert get(client) == nonblock and get(peer) == get(listener) == 0
            set_mode(client.fileno(), 0)
            client.sendall(b"flag")
            assert peer.recv(4) == b"flag"


signal.alarm(6)
family_flags(socket.AF_INET, "127.0.0.1")
family_flags(socket.AF_INET6, "::1")
print("socket flags passed")
