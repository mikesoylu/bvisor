"""A waiting TCP readv must keep the vector observed before the first byte."""
import array
import ctypes as c
import fcntl
import mmap
import os
import socket
import struct
import termios
import time

lib = c.CDLL(None, use_errno=True)
with socket.socket() as server, socket.socket() as sender:
    server.bind(("127.0.0.1", 0))
    server.listen()
    sender.connect(server.getsockname())
    with server.accept()[0] as receiver:
        receiver.setsockopt(1, socket.SO_RCVTIMEO, struct.pack("ll", 3, 0))
        receiver.setsockopt(1, socket.SO_RCVLOWAT, 4)
        with mmap.mmap(-1, 4096) as area:
            data = c.create_string_buffer(b"........", 8)
            other = c.create_string_buffer(b"xxxxxxxx", 8)
            table = (c.c_ulong * 4).from_buffer(area)
            table[:] = c.addressof(data) + 4, 2, c.addressof(data), 2
            sender.sendall(b"ab")
            child = os.fork()
            if not child:
                queued = array.array("i", [1])
                end = time.monotonic() + 2
                while queued[0]:
                    fcntl.ioctl(receiver, termios.FIONREAD, queued)
                    if time.monotonic() >= end:
                        os._exit(1)
                    time.sleep(.005)
                # A completed first part proves the reader started.
                table[2] = c.addressof(other)
                sender.sendall(b"cd")
                os._exit(0)
            size = lib.readv(receiver.fileno(), table, 2)
            changed = table[2] == c.addressof(other)
            del table
            assert os.waitpid(child, 0) == (child, 0)
            assert size == 4 and changed, (size, changed)
            assert data.raw == b"cd..ab.." and other.raw == b"xxxxxxxx", (data.raw, other.raw)
print("TCP readv snapshot passed")
