"""Check fixed-ID thread state across creation, exec and checkpoint."""
import ctypes as c
import errno
import os
import sys
import threading


lib = c.CDLL(None, use_errno=True)


def set_keep(value, error=0):
    c.set_errno(0)
    result = lib.prctl(8, c.c_ulong(value), 0, 0, 0)
    assert (result, c.get_errno()) == (-1 if error else 0, error)


def check(value):
    assert lib.prctl(7, 0, 0, 0, 0) == value
    assert lib.prctl(27, 0, 0, 0, 0) == 3 + 16 * value
    assert lib.prctl(23, 7, 0, 0, 0) == 0
    header = (c.c_uint32 * 2)(0x20080522, 0)
    caps = (c.c_uint32 * 6)()
    assert lib.syscall(125, header, caps) == 0 and not any(caps)
    assert lib.prctl(28, 0, 0, 0, 0) == -1 and c.get_errno() == errno.EPERM


check(0)
set_keep(2, errno.EINVAL)
set_keep((1 << 32) | 1, errno.EINVAL)
set_keep(0)
if sys.argv[-1] == "notify":
    set_keep(1, errno.EPERM)
    check(0)
    print("keepcaps passed")
    sys.exit(0)
set_keep(1)
check(1)
set_keep(1)
check(1)

if "barrier" in globals():
    gate, release = os.pipe()
    ready, announce = os.pipe()
    child = os.fork()
    if not child:
        check(1)
        os.write(announce, b"c")
        assert os.read(gate, 1) == b"x"
        check(1)
        os._exit(0)
    assert os.read(ready, 1) == b"c"
    seen = []

    def worker():
        check(1)
        set_keep(0)
        os.write(announce, b"w")
        assert os.read(gate, 1) == b"x"
        check(0)
        seen.append(True)

    thread = threading.Thread(target=worker)
    thread.start()
    assert os.read(ready, 1) == b"w"
    barrier()
    check(1)
    os.write(release, b"xx")
    thread.join()
    assert seen == [True] and os.waitpid(child, 0) == (child, 0)
else:
    child = os.fork()
    if not child:
        check(1)
        try:
            os.execl("/missing-keep-caps", "missing")
        except FileNotFoundError:
            pass
        check(1)
        os.execlp("python3", "python3", "-ISB", "-c", """
import ctypes as c
lib = c.CDLL(None)
assert lib.prctl(7, 0, 0, 0, 0) == 0 and lib.prctl(27, 0, 0, 0, 0) == 3
""")
    assert os.waitpid(child, 0) == (child, 0)
check(1)
set_keep(0)
check(0)
print("keepcaps passed")
