"""One-entry private IP sends preserve a completed payload on length faults."""

import ctypes as c
import errno
import mmap
import os
import select
import socket
import struct

libc = c.CDLL(None, use_errno=True)
NOW = socket.MSG_NOSIGNAL | socket.MSG_DONTWAIT
SENTINEL = 0x1122334455667788


def one(tx, rx, data, *, fault=False, count=1, short=False):
    first, second = c.create_string_buffer(data[:2]), c.create_string_buffer(data[2:])
    vec = (c.c_ulong * 8)(0, 0, c.addressof(first), min(len(data), 2), 0, 0,
                          c.addressof(second), max(len(data) - 2, 0))
    with mmap.mmap(-1, mmap.PAGESIZE, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS) as page:
        head = c.c_void_p(c.addressof(c.c_char.from_buffer(page)))
        struct.pack_into("=8Q", page, 0, 0, 0, c.addressof(vec), 4, 0, 0, 0, SENTINEL)
        if fault:
            assert libc.mprotect(head, mmap.PAGESIZE, mmap.PROT_READ) == 0
        try:
            result = libc.syscall(307, tx.fileno(), head, c.c_ulong(count), c.c_ulong(NOW))
            error = c.get_errno()
            size, padding = struct.unpack_from("=II", page, 56)
        finally:
            if fault:
                assert libc.mprotect(head, mmap.PAGESIZE, mmap.PROT_READ | mmap.PROT_WRITE) == 0
        assert padding == SENTINEL >> 32
        if fault:
            assert result == -1 and error == errno.EFAULT, (result, error)
            assert size == SENTINEL & 0xffffffff
            size = len(data)
        elif count == 0:
            assert result == 0 and size == SENTINEL & 0xffffffff
            assert not select.select([rx], [], [], 0)[0]
            return
        else:
            assert result == 1, (result, error)
            if short:
                assert 0 < size < len(data), (size, len(data))
            else:
                assert size == len(data), (size, len(data))
        # Even a failed output store follows the accepted message.
        if tx.type == socket.SOCK_DGRAM:
            assert rx.recv(2048) == data
        else:
            assert rx.recv(size, socket.MSG_WAITALL) == data[:size]
        assert not select.select([rx], [], [], .01)[0]


for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
    with socket.socket(family, socket.SOCK_DGRAM) as tx, socket.socket(family, socket.SOCK_DGRAM) as rx:
        rx.bind((host, 0))
        tx.connect(rx.getsockname())
        one(tx, rx, b"ignored", count=0)
        one(tx, rx, b"udp payload", count=0x100000001)
        one(tx, rx, b"")
        one(tx, rx, b"after udp fault", fault=True)
        with socket.socket(fileno=os.dup(tx.fileno())) as alias:
            one(alias, rx, b"udp alias")
    with socket.socket(family) as listener, socket.socket(family) as tx:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        tx.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        listener.bind((host, 0))
        listener.listen()
        tx.connect(listener.getsockname())
        with listener.accept()[0] as rx:
            one(tx, rx, b"tcp payload", count=0x100000001)
            one(tx, rx, b"after tcp fault", fault=True)
            one(tx, rx, b"")
            one(tx, rx, b"s" * 262144, short=True)

print("single IP batches passed")
