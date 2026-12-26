"""The guest sees a virtual residency vector for every mapped page."""
import ctypes as c
import errno
import mmap
import os
import tempfile
import threading

lib = c.CDLL(None, use_errno=True)
lib.mincore.argtypes = (c.c_void_p, c.c_size_t, c.c_void_p)
page = mmap.PAGESIZE


def probe(base, length, expect=0, address=None):
    count = (length + page - 1) // page if length > 0 and not expect else 0
    space = max(count, min(5, (max(0, length) + page - 1) // page))
    data = c.create_string_buffer(b"?" * (2 + space))
    ptr = c.addressof(data) + 1 if address is None else address
    c.set_errno(0)
    n = lib.mincore(base, length, ptr)
    assert (n, c.get_errno()) == (-int(bool(expect)), expect), (n, c.get_errno(), expect)
    assert data.raw[:-1] == b"?" + bytes([1]) * count + b"?" * (space - count + 1), data.raw[:20]


probe(0, 0, address=0)
probe(1, 0, errno.EINVAL)
probe(0, 1, errno.ENOMEM)
probe(0, 0, errno.EFAULT, -1)
probe(-page, 1, errno.ENOMEM)
probe(0, -1, errno.ENOMEM)
with mmap.mmap(-1, page * 5, flags=mmap.MAP_PRIVATE) as area:
    base = c.addressof(c.c_char.from_buffer(area))
    probe(base, 1)
    probe(base, page + 1)
    probe(base, page * 5)
    probe(base, 1, errno.EFAULT, 0)
    probe(base, 1, errno.EFAULT, -1)
    area[page] = 2
    assert lib.mprotect(c.c_void_p(base + page), page, 0) == 0
    probe(base, page * 5)
    probe(base + page, 1)
    probe(base, 1, errno.EFAULT, base + page)
    assert lib.munmap(c.c_void_p(base + page * 2), page) == 0
    probe(base, page * 2)
    probe(base, page * 2 + 1, errno.ENOMEM)
    probe(base, page * 5, errno.ENOMEM)
    probe(base + page * 3, page * 2)

with tempfile.TemporaryFile(dir="/tmp") as f:
    f.truncate(page * 6)
    with mmap.mmap(f.fileno(), page * 6) as area:
        base = c.addressof(c.c_char.from_buffer(area))
        probe(base, page * 6)
        area[0] = 2
        area.flush()
        area.madvise(mmap.MADV_DONTNEED)
        probe(base, page * 6)
        f.truncate(0)
        probe(base, page * 6)

        done = []

        def worker():
            for _ in range(32):
                probe(base, page * 6)
            done.append(True)

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert done == [True, True]
        child = os.fork()
        if child == 0:
            probe(base, page * 6)
            os._exit(0)
        assert os.waitpid(child, 0) == (child, 0)

# Cross a reply chunk and several vector pages. Nothing faults in the source.
with mmap.mmap(-1, 16385 * page, flags=mmap.MAP_PRIVATE) as area:
    probe(c.addressof(c.c_char.from_buffer(area)), page * 16384 + 1)
print("mapped page residency passed")
