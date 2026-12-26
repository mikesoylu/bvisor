"""Exercise mapped ranges, including after a file loses all of its names."""
import ctypes as c
import errno
import mmap
import os
import tempfile
import threading

lib = c.CDLL(None, use_errno=True)
lib.syscall.restype = c.c_long
page = mmap.PAGESIZE


def sync(address, length, flags, error=0):
    c.set_errno(0)
    ret = lib.syscall(26, c.c_ulong(address), c.c_ulong(length), c.c_ulong(flags))
    assert (ret, c.get_errno()) == (-int(bool(error)), error), (ret, c.get_errno(), flags, length, error)


sync(0, 0, 4)
sync(0, -1, 1)
sync(-page, 1, 4, errno.ENOMEM)
sync(0, page, 0, errno.ENOMEM)
sync(1, 0, 0, errno.EINVAL)
for n in (5, 7, 8, 32, -1):
    sync(0, 0, n, errno.EINVAL)

for source in ("memfd", "tmpfs"):
    if source == "memfd":
        fd = os.memfd_create("mapping", 11)
    else:
        fd, path = tempfile.mkstemp(dir="/tmp")
        os.unlink(path)
    os.ftruncate(fd, page * 3)
    shared = mmap.mmap(fd, page * 3, flags=mmap.MAP_SHARED)
    private = mmap.mmap(fd, page * 3, flags=mmap.MAP_PRIVATE)
    shared[0:4] = b"both"
    private[0:4] = b"mine"
    base = c.addressof(c.c_char.from_buffer(shared))
    local = c.addressof(c.c_char.from_buffer(private))
    os.close(fd)
    for kind in (0, 1, 2, 3, 4, 6, (1 << 32) | 4):
        sync(base, page + 1, kind)
        sync(local, page * 3, kind)
    assert shared[:4] == b"both" and private[:4] == b"mine"
    # Split the two outer segments. Even PROT_NONE is mapped for msync.
    assert lib.mprotect(c.c_void_p(local + page), page, 0) == 0
    sync(local, page * 3, 1)
    sync(local, page * 3, 4)
    assert lib.munmap(c.c_void_p(local + page), page) == 0
    for kind in (0, 1, 4, 6):
        sync(local, page, kind)
        sync(local, page + 1, kind, errno.ENOMEM)
        sync(local, page * 3, kind, errno.ENOMEM)
        sync(local + page * 2, 1, kind)
    private.close()
    shared.close()

with mmap.mmap(-1, page, flags=mmap.MAP_PRIVATE) as anon:
    addr = c.addressof(c.c_char.from_buffer(anon))
    results = []

    def worker():
        for i in range(32):
            sync(addr, page, 4)
        results.append(True)

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results == [True, True]

print("mapping synchronization passed")
