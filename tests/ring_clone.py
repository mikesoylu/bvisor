"""Linux 6.12 registered buffer cloning, lifetime and checkpoint checks."""
import ctypes as c
import errno
import os
import sys
import threading

if "Ring" not in globals():
    from uring import DISABLED, Ring, addr, register_rules, syscall, word


def clone(dst, source, flags=0, *, error=None, pad=0, count=1, registered=False):
    arg = (c.c_uint32 * 8)(source, flags)
    arg[7] = pad
    opcode = 30 | (1 << 31) if registered else 30
    return syscall(427, dst, opcode, addr(arg), count, error=error)


def exercise(indexed):
    src = Ring(4)
    dst = Ring(4)
    fd = os.memfd_create("data")
    os.write(fd, b"cloned data")
    a = c.create_string_buffer(16)
    b = c.create_string_buffer(16)
    slots = (word * 6)(addr(a), 12, 0, 0, addr(b), 7)
    tags = (word * 3)(401, 0, 402)
    table = (word * 4)(3, 0, addr(slots), addr(tags))
    change = (word * 4)(0, addr(slots)+16, 0, 1)

    def read(q, buf, slot, result):
        q.push(4, 13, fd, 0, addr(buf), 6, buf_index=slot)
        assert q.submit(1, 1) == 1
        got = q.pop()
        assert got == (13, result, 0), got

    syscall(427, dst.fd, 30, 0, 1, error=errno.EINVAL)
    syscall(427, dst.fd, 30, 1, 1, error=errno.EFAULT)
    clone(dst.fd, src.fd, count=0, error=errno.EINVAL)
    clone(dst.fd, src.fd, count=2, error=errno.EINVAL)
    clone(dst.fd, src.fd, pad=1, error=errno.EINVAL)
    clone(dst.fd, src.fd, 2, error=errno.EINVAL)
    clone(dst.fd, 16, 1, error=errno.EINVAL)
    clone(dst.fd, -1, error=errno.EBADF)
    clone(dst.fd, fd, error=errno.EOPNOTSUPP)
    clone(dst.fd, src.fd, error=errno.ENXIO)
    clone(dst.fd, dst.fd, error=errno.ENXIO)
    syscall(427, src.fd, 15, addr(table), 32)
    clone(src.fd, src.fd, error=errno.EBUSY)
    child = os.fork()
    if not child:
        other = Ring(2)
        clone(other.fd, src.fd, error=errno.EINVAL)
        syscall(427, other.fd, 15, addr(table), 32)
        clone(dst.fd, other.fd, error=errno.EINVAL)
        os._exit(0)
    assert os.waitpid(child, 0) == (child, 0)
    restricted = Ring(2, DISABLED)
    register_rules(restricted.fd, [(1, 0)])
    syscall(427, restricted.fd, 12, 0, 0)
    clone(restricted.fd, src.fd, error=errno.EACCES)
    restricted.close()

    results = []

    def thread():
        alias = os.dup(src.fd)
        try:
            results.append(clone(dst.fd, alias))
        finally:
            os.close(alias)

    worker = threading.Thread(target=thread)
    worker.start()
    worker.join()
    del worker
    assert results == [0]
    clone(dst.fd, src.fd, error=errno.EBUSY)
    syscall(427, dst.fd, 30, 1, 1, error=errno.EBUSY)
    if indexed:
        dst2 = Ring(4)
        links = (word * 4)(6, src.fd, 7, dst2.fd)
        assert syscall(427, dst.fd, 20, addr(links), 2) == 2
        clone(7, 5, 1, registered=True, error=errno.EBADF)
        assert clone(7, 6, 1, registered=True) == 0
        assert syscall(427, 7, (1 << 31) | 1, 0, 0) == 0
        src_number = src.fd
        src.close()
        # The source slot still resolves the ring after fd reuse.
        os.dup2(fd, src_number)
        clone(dst2.fd, src_number, error=errno.EOPNOTSUPP)
        assert clone(dst2.fd, 6, 1) == 0
        links[1] = links[3] = 0
        assert syscall(427, dst.fd, 21, addr(links), 2) == 2
        os.close(src_number)
        read(dst2, b, 2, 6)
        dst2.close()
    else:
        assert syscall(427, src.fd, 16, addr(change), 32) == 1
        assert src.submit(0, 1) == 0 and src.pop() == (401, 0, 0)
        read(src, a, 0, -errno.EFAULT)
        read(dst, a, 0, 6)
        syscall(427, src.fd, 1, 0, 0)
        src.close()

    if "barrier" in globals():
        probe = (word * 4)()
        syscall(427, dst.fd, 8, addr(probe), 0)
        barrier()
    a.raw = bytes(16)
    read(dst, a, 0, 6)
    assert a.value == b"cloned"
    read(dst, b, 1, -errno.EFAULT)
    read(dst, b, 2, 6)
    assert b.value == b"cloned"
    second = Ring(4)
    assert clone(second.fd, dst.fd) == 0
    # The source tags were never copied. Replacing slot zero must not
    # generate a retirement completion on this ring.
    assert syscall(427, dst.fd, 16, addr(change), 32) == 1
    read(dst, a, 0, -errno.EFAULT)
    read(second, a, 0, 6)
    dst.close()
    read(second, b, 2, 6)
    syscall(427, second.fd, 1, 0, 0)
    read(second, a, 0, -errno.EFAULT)
    second.close()
    os.close(fd)
    os.write(1, b"cloned\n")


exercise(sys.argv[1:] == ["indexed"])
