"""Repeated select sets revalidate slots and count ready bits in each set."""
import ctypes as c
import errno
import os
import socket

lib = c.CDLL(None, use_errno=True)
empty = (c.c_long * 2)(0, 8)


def sample(nr, reader, writer, expected, exceptional=0):
    masks = list(map(c.c_ulong, (reader, writer, exceptional)))
    timeout = (c.c_ulong * 2)()
    nfds = (reader | writer | exceptional).bit_length()
    assert 0 < nfds <= 64
    args = [c.byref(m) for m in masks]
    rc = lib.syscall(nr, nfds, *args, timeout, None if nr == 23 else empty)
    if expected is None:
        assert rc == -1 and c.get_errno() == errno.EBADF, (rc, c.get_errno())
        return
    got = tuple(m.value for m in masks)
    assert got == expected and rc == sum(x.bit_count() for x in expected), (nr, rc, got, expected)


for nr in (23, 270):
    rd, wr = os.pipe()
    alias = os.dup(rd)
    ready = os.eventfd(1)
    bits = (1 << rd) | (1 << ready)
    both = 1 << ready
    outputs = both | (1 << wr)
    try:
        for _ in range(14):
            sample(nr, bits, outputs, (both, outputs, 0))
        os.write(wr, b"a")
        for _ in range(14):
            sample(nr, bits, outputs, (bits, outputs, 0))
        assert os.read(alias, 1) == b"a"
        assert os.eventfd_read(ready) == 1
        sample(nr, bits, outputs, (0, outputs, 0))
        # Replace a watched slot. Keep the old pipe readable so that
        # a stale registration would return the opposite result.
        substitute = os.eventfd(0)
        os.dup2(substitute, rd)
        os.close(substitute)
        os.write(wr, b"b")
        for _ in range(14):
            sample(nr, bits, outputs, (0, outputs, 0))
        os.eventfd_write(rd, 5)
        for _ in range(14):
            sample(nr, bits, outputs, (1 << rd, outputs, 0))
        sample(nr, bits, outputs, (1 << rd, outputs, 0), bits | outputs)
        os.close(rd)
        sample(nr, bits, outputs, None)
        rd = -1
        assert os.read(alias, 1) == b"b"
    finally:
        for fd in (rd, wr, alias, ready):
            if fd >= 0:
                os.close(fd)
    closed, peer = socket.socketpair()
    peer.close()
    with closed:
        bit = 1 << closed.fileno()
        for _ in range(12):
            sample(nr, bit, bit, (bit, bit, 0))
    rd, wr = os.pipe()
    os.close(wr)
    try:
        for _ in range(12):
            sample(nr, 0, 1 << rd, (0, 0, 0))
        for _ in range(12):
            sample(nr, 1 << rd, 0, (1 << rd, 0, 0))
    finally:
        os.close(rd)

print("repeated select passed")
