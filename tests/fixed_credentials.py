"""Exercise fixed-ID outputs and virtual capability operations across task lifetimes."""
import ctypes as c
import errno
import os
import threading


lib = c.CDLL(None, use_errno=True)
word = c.c_uint32
expected = (70001, 80002)


def check():
    for nr, identity in zip((118, 120), expected):
        values = (word * 3)()
        assert lib.syscall(nr, *(c.byref(values, i) for i in [0, 4, 8])) == 0
        assert list(values) == [identity] * 3
        # The first output precedes a fault at the second address.
        values[0], values[2] = 0, 9
        assert lib.syscall(nr, c.byref(values), None, c.byref(values, 8)) == -1
        assert c.get_errno() == errno.EFAULT and (values[0], values[2]) == (identity, 9)

    with open("/proc/thread-self/status") as f:
        groups = [int(gid) for gid in next(line for line in f if line.startswith("Groups:")).split()[1:]]
    assert os.getgroups() == groups
    raw = (word * (len(groups) + 1))()
    raw[-1] = 0xffffffff
    assert lib.syscall(115, c.c_ulong(1 << 32 | len(groups)), raw) == len(groups)
    assert list(raw) == groups + [0xffffffff]

    header = (word * 2)()
    assert lib.syscall(125, header, None) == 0 and header[0] == 0x20080522
    for target in [0, threading.get_native_id(), os.getpid(), 1]:
        data = (word * 6)(*[0xffffffff] * 6)
        header[1] = target
        assert lib.syscall(125, header, data) == 0 and not any(data)
    assert lib.syscall(125, None, data) == -1 and c.get_errno() == errno.EFAULT
    header[1] = 0xffffffff
    assert lib.syscall(125, header, data) == -1 and c.get_errno() == errno.EINVAL
    header[1] = 0x7fffffff
    assert lib.syscall(125, header, data) == -1 and c.get_errno() == errno.ESRCH
    assert lib.syscall(126, header, data) == -1 and c.get_errno() == errno.EPERM
    header[1] = threading.get_native_id()
    assert lib.syscall(126, header, data) == 0
    data[0] = 1
    assert lib.syscall(126, header, data) == -1 and c.get_errno() == errno.EPERM
    assert lib.syscall(125, header, data) == 0 and not any(data)
    header[0] = 0
    assert lib.syscall(126, header, None) == -1 and c.get_errno() == errno.EINVAL
    assert header[0] == 0x20080522
    return True


check()
result = []
worker = threading.Thread(target=lambda: result.append(check()))
worker.start()
worker.join()
assert result == [True]
child = os.fork()
if not child:
    os._exit(0 if check() else 1)
assert os.waitpid(child, 0) == (child, 0)
check()
print("fixed credentials passed")
