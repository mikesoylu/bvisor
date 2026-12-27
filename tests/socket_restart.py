"""Deadlines on the socket, signal restarts and published prefixes."""
import ctypes as c
import errno
import os
import signal
import socket
import struct
import time

lib = c.CDLL(None, use_errno=True)
seen = []
signal.signal(signal.SIGALRM, lambda n, frame: seen.append(n))
signal.siginterrupt(signal.SIGALRM, False)
timeout = struct.pack("ll", 0, 450000)
data = c.create_string_buffer(8)
vec = (c.c_ulong * 2)(c.addressof(data), 8)
msg = (c.c_ulong * 8)(0, 0, c.addressof(vec), 1)
addr = c.create_string_buffer(128)
size = c.c_uint(128)


def interrupted(fd, nr, args, prefix=b""):
    seen.clear()
    data.raw = b"." * 8
    msg[7] = 0
    signal.setitimer(signal.ITIMER_REAL, .05)
    try:
        n = lib.syscall(nr, fd, *args)
        err = c.get_errno()
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    info = fd, nr, n, err, seen, data.raw
    assert seen == [signal.SIGALRM], info
    if prefix:
        if nr == 299:
            assert (n, msg[7]) == (1, len(prefix)), (info, msg[7])
        else:
            assert n == len(prefix), info
        assert data.raw == prefix.ljust(8, b"."), info
    else:
        assert n == -1 and err == errno.EINTR and data.raw == b"." * 8, info


with socket.socket() as server, socket.socket() as client:
    server.bind(("127.0.0.1", 0))
    server.listen()
    client.connect(server.getsockname())
    with server.accept()[0] as peer:
        for reader, writer in ((peer, client), (client, peer)):
            with reader.dup() as alias:
                alias.setsockopt(1, socket.SO_RCVTIMEO, timeout)
                for nr, args in (
                    (45, (data, 8, socket.MSG_WAITALL, None, None)),
                    (45, (data, 8, socket.MSG_WAITALL, addr, c.byref(size))),
                    (45, (data, 8, 0, addr, c.byref(size))),
                    (47, (msg, 0)),
                    (47, (msg, socket.MSG_WAITALL)),
                    (299, (msg, 1, socket.MSG_WAITALL, None)),
                ):
                    interrupted(reader.fileno(), nr, args)
                writer.sendall(b"abc")
                interrupted(alias.fileno(), 47, (msg, socket.MSG_WAITALL), b"abc")
                alias.setsockopt(1, socket.SO_RCVLOWAT, 6)
                for flags in (0, socket.MSG_WAITALL):
                    for nr, args in (
                        (45, (data, 8, flags, None, None)),
                        (45, (data, 8, flags, addr, c.byref(size))),
                        (47, (msg, flags)),
                        (299, (msg, 1, flags, None)),
                    ):
                        writer.sendall(b"uvw")
                        interrupted(reader.fileno(), nr, args, b"uvw")
                        try:
                            extra = alias.recv(1, socket.MSG_DONTWAIT)
                        except BlockingIOError:
                            pass
                        else:
                            raise AssertionError((nr, flags, extra))
                alias.setsockopt(1, socket.SO_RCVLOWAT, 1)
                writer.sendall(b"z")
                assert alias.recv(8) == b"z"
                alias.setsockopt(1, socket.SO_RCVTIMEO, bytes(16))

        # SIGCHLD uses the default disposition. The first child exits
        # while a timed peek is waiting for the remaining two bytes.
        peer.setsockopt(1, socket.SO_RCVTIMEO, struct.pack("ll", 2, 0))
        peer.setsockopt(1, socket.SO_RCVLOWAT, 4)
        assert signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
        flags = socket.MSG_PEEK | socket.MSG_WAITALL
        vec[1] = 4
        for nr, args in ((45, (data, 4, flags, None, None)), (47, (msg, flags)),
                         (299, (msg, 1, flags, None))):
            client.sendall(b"ab")
            idle = os.fork()
            if not idle:
                time.sleep(.05)
                os._exit(0)
            sender = os.fork()
            if not sender:
                time.sleep(.16)
                client.sendall(b"cd")
                os._exit(0)
            msg[7] = 0
            n = lib.syscall(nr, peer.fileno(), *args)
            err = c.get_errno()
            for pid in (idle, sender):
                assert os.waitpid(pid, 0) == (pid, 0)
            assert (n, msg[7]) == ((1, 4) if nr == 299 else (4, 0)), (nr, n, err, msg[7])
            assert data.raw[:4] == b"abcd" and peer.recv(4) == b"abcd"
        vec[1] = 8
        peer.setsockopt(1, socket.SO_RCVLOWAT, 1)
        peer.setsockopt(1, socket.SO_RCVTIMEO, bytes(16))

        # Removing the timeout re-enables the handler's SA_RESTART.
        pid = os.fork()
        if not pid:
            time.sleep(.18)
            client.sendall(b"12345678")
            os._exit(0)
        seen.clear()
        signal.setitimer(signal.ITIMER_REAL, .04)
        assert lib.syscall(47, peer.fileno(), msg, socket.MSG_WAITALL) == 8
        assert seen == [signal.SIGALRM] and data.raw == b"12345678"
        assert os.waitpid(pid, 0) == (pid, 0)

with socket.socket(type=socket.SOCK_DGRAM) as receiver:
    receiver.bind(("127.0.0.1", 0))
    receiver.setsockopt(1, socket.SO_RCVTIMEO, timeout)
    interrupted(receiver.fileno(), 299, (msg, 1, 0, None))
print("socket interruption passed")
