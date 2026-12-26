"""Private System V detach follows the live mapping and original base."""
import ctypes as c
import errno
import os
import sys


lib = c.CDLL(None, use_errno=True)
lib.shmat.restype = c.c_void_p
lib.shmdt.argtypes = [c.c_void_p]
page = os.sysconf("SC_PAGE_SIZE")
bad = c.c_void_p(-1).value


def reject(address, code=errno.EINVAL):
    assert lib.shmdt(address) == -1 and c.get_errno() == code, (address, c.get_errno())


if "filtered" in sys.argv:
    reject(0x3456, errno.EBUSY)
reject(0x3457)
reject(0x1000)
segment = lib.shmget(0, 3 * page, 0o600)
assert segment >= 0
base = lib.shmat(segment, None, 0)
view = lib.shmat(segment, None, 0x1000)
assert base != bad and view != bad and base != view
assert lib.shmctl(segment, 0, None) == 0
c.memmove(base + page, b"live", 4)
reject(base + 1)
reject(base + page)
assert lib.mprotect(c.c_void_p(base + 2 * page), page, 0) == 0
assert lib.munmap(c.c_void_p(base), page) == 0
pid = os.fork()
if not pid:
    assert lib.shmdt(base) == 0
    reject(base)
    assert c.string_at(view + page, 4) == b"live"
    os._exit(0)
assert os.waitpid(pid, 0) == (pid, 0)
assert c.string_at(base + page, 4) == b"live"
assert lib.shmdt(base) == 0
reject(base)
assert c.string_at(view + page, 4) == b"live"
assert lib.shmdt(view) == 0
reject(view)
