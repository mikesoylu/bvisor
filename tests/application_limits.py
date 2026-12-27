"""Self limits, explicit TIDs, permission-checked output and live changes."""
import ctypes as c
import errno
import mmap
import os
import resource
import threading

lib = c.CDLL(None, use_errno=True)
Pair = c.c_ulong * 2


def check():
    tid = threading.get_native_id()
    for kind in range(16):
        result = Pair()
        assert lib.syscall(97, kind, result) == 0
        for target in (0, tid, os.getpid(), 0x1234000000000000 | tid):
            values = Pair()
            code = lib.syscall(302, c.c_ulong(target), kind, None, values)
            assert code == 0 and list(values) == list(result), (kind, target, code, c.get_errno())
    assert lib.syscall(302, tid, 16, None, None) == -1 and c.get_errno() == errno.EINVAL
    with mmap.mmap(-1, 8192, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS) as mem:
        start = c.addressof(c.c_char.from_buffer(mem))
        page = c.c_void_p(start + 4096)
        assert lib.mprotect(page, 4096, mmap.PROT_READ) == 0
        for ptr in (page, c.c_void_p(start + 4088)):
            assert lib.syscall(302, tid, 7, None, ptr) == -1 and c.get_errno() == errno.EFAULT
        assert lib.mprotect(page, 4096, mmap.PROT_READ | mmap.PROT_WRITE) == 0


outcomes = []


def worker():
    check()
    outcomes.append(True)


check()
prior = resource.getrlimit(resource.RLIMIT_NOFILE)
resource.setrlimit(resource.RLIMIT_NOFILE, (min(256, prior[0]), prior[1]))
try:
    thread = threading.Thread(target=worker)
    thread.start()
    thread.join()
    assert outcomes == [True]
    check()
finally:
    resource.setrlimit(resource.RLIMIT_NOFILE, prior)
check()
print("Task limits passed")
