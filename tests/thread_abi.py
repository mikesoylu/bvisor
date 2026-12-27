"""Check the scalar ABI of the fast synchronization rules on Linux and runb."""
import ctypes as c
import errno
import os
import sys
import threading
from concurrent.futures import ThreadPoolExecutor

lib = c.CDLL(None, use_errno=True)
lib.syscall.restype = c.c_long


def call(nr, *arguments):
    rc = lib.syscall(nr, *map(c.c_ulong, arguments))
    return rc if rc >= 0 else -c.get_errno()


high = 1 << 32
value = c.c_uint(1)
ptr = c.addressof(value)
for bit in 0, 128:
    for op in 0, 9, 9 | 256:
        assert call(202, ptr, high | op | bit, 0, 0, 0, 1) == -errno.EAGAIN
    for op in 1, 10:
        assert call(202, ptr, high | op | bit, 1, 0, 0, 1) == 0
    for op in 2, 14, 127, 256, 257, 512:
        assert call(202, ptr, op | bit, 1, 0, 0, 1) == -errno.ENOSYS
    assert call(202, ptr, 256 | bit, 1, 1, 0, 1) == -errno.EFAULT
    assert call(202, ptr, 9 | bit, 1, 0, 0, 0) == -errno.EINVAL

# A mismatched word returns EAGAIN without sleeping. Linux ignores
# clockid when timeout is NULL, even with all bits set.
wait = (c.c_ulong * 3)(0, ptr, 2 | 128)
base = c.addressof(wait)
assert call(449, base, high | 1, high, 0, -1) == -errno.EAGAIN
for length, flags, timeout, clock in ((0, 0, 0, 0), (129, 0, 0, 0), (1, 1, 0, 1),
                                      (1, 0, 1, 2), (1, 0, high, -1)):
    assert call(449, base, length, flags, timeout, clock) == -errno.EINVAL
assert call(449, base, 1, 0, 1, 1) == -errno.EFAULT

for size, flags in ((31, 0), (32, 0), (32, 2), (64, 3)):
    assert call(334, 1, size, flags, 0) == -errno.EINVAL
for flags in range(9):
    assert call(318, 0, 0, high | flags) == (0 if flags < 6 else -errno.EINVAL)


def robust():
    head, length = c.c_ulong(), c.c_ulong()
    tid = threading.get_native_id()
    for target in 0, tid, high | tid:
        result = call(274, target, c.addressof(head), c.addressof(length))
        if target and sys.argv[1:] == ["notify"]:
            assert result == -errno.EPERM
        else:
            assert result == 0 and head.value and length.value == 24
            if not target:
                own = head.value
            assert own == head.value
        head.value = length.value = 0
    if tid != os.getpid() and sys.argv[1:]:
        assert call(274, os.getpid(), c.addressof(head), c.addressof(length)) == -errno.EPERM
        assert head.value == length.value == 0
    return own


with ThreadPoolExecutor(1) as pool:
    assert robust() != pool.submit(robust).result()
