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


def hint(address, length, error=0):
    for kind in (3, 20, 21, 0x100000015):
        c.set_errno(0)
        result = lib.syscall(28, c.c_void_p(address), c.c_size_t(length), c.c_ulong(kind))
        assert (result, c.get_errno()) == (-int(bool(error)), error), (result, c.get_errno(), address, length, error)


hint(0, 0)
hint(1, 0, errno.EINVAL)
hint(0, page, errno.ENOMEM)
hint(0, -1, errno.EINVAL)
hint(-page, page, errno.EINVAL)


def unlock(address, length, error=0):
    c.set_errno(0)
    result = lib.munlock(c.c_void_p(address), c.c_size_t(length))
    assert (result, c.get_errno()) == (-int(bool(error)), error), (result, c.get_errno(), address, length, error)


unlock(0, 0)
unlock(1, 0, errno.ENOMEM)
unlock(-page, page, errno.EINVAL)
unlock(0, -1)
unlock(1, -1)
unlock(2, -1, errno.ENOMEM)
unlock(0, -page, errno.ENOMEM)
unlock(page, -page, errno.EINVAL)
assert lib.munlockall() == 0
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
    hint(local, page * 3)
    hint(base, page * 3)
    assert shared[:4] == b"both" and private[:4] == b"mine"
    unlock(local + 1, page * 3 - 1)
    unlock(local + page - 1, 2)
    assert lib.munmap(c.c_void_p(local + page), page) == 0
    unlock(local + 1, page - 1)
    hint(local, page + 1, errno.ENOMEM)
    hint(local, page * 3, errno.ENOMEM)
    hint(local + 2 * page, 1)
    unlock(local + 1, page, errno.ENOMEM)
    unlock(local, page * 3, errno.ENOMEM)
    unlock(local + page, 0)
    unlock(local + page + 1, 0, errno.ENOMEM)
    unlock(local + 2 * page, page)
    assert lib.munlockall() == 0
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
            unlock(addr, page)
        results.append(True)

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results == [True, True]

print("mapping synchronization passed")
