"""Read-only seccomp ABI checks for Linux and runb."""
import ctypes as c
import errno
import sys
import threading


lib = c.CDLL(None, use_errno=True)


def check():
    def query(op, flags, arg, error=0):
        c.set_errno(0)
        result = lib.syscall(317, c.c_ulong(op), c.c_ulong(flags), arg)
        assert (result, c.get_errno()) == (-int(bool(error)), error), (op, flags, result, c.get_errno())

    sizes = (c.c_ubyte * 8)(*([0x5a] * 8))
    dest = c.byref(sizes, 1)
    action = c.c_uint(0x7fff0000)
    if sys.argv[1:] == ["denied"]:
        query(2, 0, c.byref(action), 42)
        query(3, 0, dest, 43)
        assert bytes(sizes) == b"Z" * 8
        return
    for op in (2, 3):
        query(op, 1, None, errno.EINVAL)
        query(op, 0, None, errno.EFAULT)
        query(op, 0, c.c_void_p(-1), errno.EFAULT)
    for code in (0, 0x80000000, 0x30000, 0x50000, 0x7fc00000, 0x7ff00000, 0x7ffc0000, 0x7fff0000):
        action.value = code
        query(2, 0, c.byref(action))
        assert action.value == code
        action.value |= 1
        query(2, 0, c.byref(action), errno.EOPNOTSUPP)
    query(3, 1, dest, errno.EINVAL)
    assert bytes(sizes) == b"Z" * 8
    query((1 << 32) | 3, 1 << 32, dest)
    assert list(sizes) == [0x5a, 80, 0, 24, 0, 64, 0, 0x5a]


check()
passed = []


def worker():
    check()
    passed.append(True)


thread = threading.Thread(target=worker)
thread.start()
thread.join()
assert passed == [True]
