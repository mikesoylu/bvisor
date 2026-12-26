"""Fixed-ID shared-memory mapping, permission and issuer lifetime checks."""
import ctypes as c
import errno
import os
import struct
import sys
import threading


lib = c.CDLL(None, use_errno=True)
lib.shmat.restype = c.c_void_p
bad = c.c_void_p(-1).value
info = (c.c_ulong * 9)()
assert lib.shmctl(0, 3, info) >= 0 and 0 < info[2] <= 256, list(info)
assert lib.shmget(0, c.c_ulong(info[0] + 1), 0o600) == -1 and c.get_errno() == errno.EINVAL
key = 0x1834
segment = lib.shmget(key, 4096, 0o3600)
assert segment >= 0, c.get_errno()
assert lib.shmget(key, 0, 0o400) == segment
if "filtered" in sys.argv:
    assert lib.syscall(30, segment, None, c.c_ulong(0x100001000)) == -1 and c.get_errno() == errno.EBUSY


def reject(identifier, flags, code):
    assert lib.shmat(identifier, None, flags) == bad and c.get_errno() == code, (flags, c.get_errno())


reject(segment, 1, errno.EINVAL)
reject(segment, 0x8000, errno.EACCES)
main = lib.shmat(segment, None, 0)
assert main != bad
c.memmove(main, b"hello", 5)
status = c.create_string_buffer(112)
assert lib.shmctl(segment, 2, status) == 0
struct.pack_into("=I", status, 20, 0o400)
assert lib.shmctl(segment, 1, status) == 0
reject(segment, 0, errno.EACCES)
assert lib.shmctl(segment, 0, None) == 0
assert lib.shmget(key, 0, 0o400) == -1 and c.get_errno() == errno.ENOENT
replacement = lib.shmget(key, 4096, 0o3600)
assert replacement >= 0 and replacement != segment
results = []


def attach():
    readonly = lib.shmat(segment, None, 0x1000)
    if readonly == bad:
        return
    results.append(c.string_at(readonly, 5) == b"hello" and lib.shmdt(c.c_void_p(readonly)) == 0)


for n in range(1056 if "churn" in sys.argv else 4):
    thread = threading.Thread(target=attach)
    thread.start()
    thread.join()
    assert len(results) == n + 1 and results[-1], (n, os.getpid())
assert lib.shmdt(c.c_void_p(main)) == 0
reject(segment, 0x1000, errno.EINVAL)
assert lib.shmctl(replacement, 0, None) == 0
