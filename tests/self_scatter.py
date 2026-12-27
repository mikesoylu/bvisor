"""Interleaved self copies, short prefixes and in-place copy ordering."""
import ctypes as c
import errno
import os

lib = c.CDLL(None, use_errno=True)
pid = os.getpid()
size = 1024 * 1024
block = c.create_string_buffer(size * 2 + 16)
base = c.addressof(block)


def table(rows):
    return (c.c_ulong * (2 * len(rows)))(*(x for pair in rows for x in pair))


def transfer(write, source, dest, expected):
    op = lib.process_vm_writev if write else lib.process_vm_readv
    local, remote = (source, dest) if write else (dest, source)
    result = op(pid, table(local), len(local), table(remote), len(remote), 0)
    err = c.get_errno()
    assert (result if result >= 0 else -err) == expected, (write, result, err, expected)


# Both bounding boxes cover most of the allocation. All of their
# individual ranges are disjoint and adjacent, even in reverse order.
slots = [(base + i * 2048, 1024) for i in range(1024)]
targets = [(p + n, n) for p, n in reversed(slots)]
for write in (False, True):
    for index, (p, n) in enumerate(slots):
        c.memset(p, index % 251, n)
        c.memset(p + n, 0xff, n)
    transfer(write, slots, targets, size)
    for (p, n), (q, _) in zip(slots, targets):
        assert c.string_at(p, n) == c.string_at(q, n)

    # A source can be repeated. The last destination range would
    # overlap it, but lies past the end of this transfer.
    c.memmove(base, b"abcdef", 6)
    transfer(write, [(base, 4), (base, 2)], [(base + 4, 6), (base, 4)], 6)
    assert c.string_at(base + 4, 6) == b"abcdab"
    transfer(write, [(base, size)], [(base + 32, 32)], 32)
    assert c.string_at(base + 32, 32) == c.string_at(base, 32)

    n = 131072
    c.memset(base, 87, n)
    c.memset(base + n, 58, n + 8)
    transfer(write, [(base, n), (0, 8)], [(base + n, n + 8)], n)
    assert c.string_at(base + n, n + 8) == b"W" * n + b":" * 8
    c.memset(base + n, 58, n + 8)
    transfer(write, [(base, n + 8)], [(base + n + 8, n), (0, 8)], n)
    assert c.string_at(base + n, n + 8) == b":" * 8 + b"W" * n
    transfer(write, [(base, 1)], [(0, 1)], -errno.EFAULT)

    # The following source byte is the preceding destination byte.
    # It must be read after the preceding write.
    c.memmove(base, b"abc", 3)
    transfer(write, [(base, 1), (base + 1, 1)], [(base + 1, 1), (base + 2, 1)], 2)
    assert c.string_at(base, 3) == b"aaa"
    transfer(write, [(base, size + 1)], [(base + size + 1, size + 1)], size + 1)
    assert c.string_at(base, size + 1) == c.string_at(base + size + 1, size + 1)
