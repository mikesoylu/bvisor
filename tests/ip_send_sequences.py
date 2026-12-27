"""Nonblocking private IP batches publish only complete message lengths."""
import ctypes as c
import mmap
import select
import socket
import struct

lib = c.CDLL(None, use_errno=True)
sentinel = 0x12345678ABCDEF01
flags = socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL


def sequence(tx, rx, count, fault=False, bad=False):
    parts = [c.create_string_buffer(bytes([i + 1]) * (2 + i)) for i in range(count)]
    vectors = (c.c_ulong * (count * 2))()
    page = mmap.PAGESIZE
    with mmap.mmap(-1, page * 2, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS) as raw:
        # The second length can fault after the first has been returned.
        base = c.addressof(c.c_char.from_buffer(raw))
        head = base + page - 64
        for i, part in enumerate(parts):
            vectors[2 * i] = c.addressof(part) if i != 1 or not bad else 0
            vectors[2 * i + 1] = len(part) - 1
            struct.pack_into("=8Q", raw, page - 64 + 64 * i, 0, 0, c.addressof(vectors) + i * 16,
                             1, 0, 0, 0, sentinel)
        if fault:
            assert lib.mprotect(c.c_void_p(base + page), page, mmap.PROT_READ) == 0
        try:
            n = lib.syscall(307, tx.fileno(), c.c_void_p(head), c.c_ulong(count | (1 << 32)), c.c_ulong(flags))
            err = c.get_errno()
        finally:
            if fault:
                assert lib.mprotect(c.c_void_p(base + page), page, mmap.PROT_READ | mmap.PROT_WRITE) == 0
        assert n == (1 if fault or bad else count), (tx.type, n, err)
        for i, part in enumerate(parts):
            entry, = struct.unpack_from("=Q", raw, page - 8 + 64 * i)
            wanted = ((sentinel & ~0xffffffff) | (len(part) - 1)) if i < n else sentinel
            assert entry == wanted, (tx.type, i, hex(entry), hex(wanted))
        for part in parts[:n + int(fault)]:
            assert select.select([rx], [], [], 1)[0]
            observed = rx.recv(len(part) - 1, socket.MSG_WAITALL)
            assert observed == part.raw[:-1], (tx.type, n, observed)
        assert not select.select([rx], [], [], .005)[0]


def cases(tx, rx):
    sequence(tx, rx, 2)
    sequence(tx, rx, 64)
    sequence(tx, rx, 3, fault=True)
    sequence(tx, rx, 3, bad=True)


for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
    with socket.socket(family, socket.SOCK_DGRAM) as tx, socket.socket(family, socket.SOCK_DGRAM) as rx:
        rx.bind((host, 0))
        tx.connect(rx.getsockname())
        cases(tx, rx)
    with socket.socket(family) as listener, socket.socket(family) as tx:
        listener.bind((host, 0))
        listener.listen()
        tx.connect(listener.getsockname())
        with listener.accept()[0] as rx:
            cases(tx, rx)
print("nonblocking IP batches passed")
