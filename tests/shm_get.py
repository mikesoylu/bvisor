"""Private System V lookups preserve the issuer's IDs and raw OCI inputs."""
import ctypes as c
import errno
import os
import struct
import sys
from concurrent.futures import ThreadPoolExecutor

lib = c.CDLL(None, use_errno=True)
key = int.from_bytes(os.urandom(3), "little") + 1


def get(number, size, flags, expected=0):
    rc = lib.syscall(29, c.c_ulong(number), c.c_ulong(size), c.c_ulong(flags), 17, 19, 23)
    if expected:
        assert rc == -1 and c.get_errno() == expected, (rc, c.get_errno(), expected)
    else:
        assert rc >= 0, (rc, c.get_errno())
    return rc


def inspect(segment, pid):
    buf = c.create_string_buffer(112)
    assert lib.shmctl(segment, 2, buf) == 0
    assert struct.unpack_from("=I", buf, 80)[0] == pid
    assert struct.unpack_from("=II", buf, 4) == (os.geteuid(), os.getegid())


def worker(segment):
    for _ in range(16):
        assert get(key, 0, 0o400) == segment
    private = get(0, 48, 0o600)
    try:
        inspect(private, os.getpid())
    finally:
        assert lib.shmctl(private, 0, None) == 0
    return 17


get(key, 0, 0, errno.ENOENT)
segment = get(key, 4097, 0o3600)
try:
    inspect(segment, os.getpid())
    get(key, 0, 0o3600, errno.EEXIST)
    get(key, 4098, 0o400, errno.EINVAL)
    assert get(key, 0, 0o1400) == segment
    assert get(key | (11 << 32), 0, 0o400 | (1 << 41)) == segment
    other = get(1 << 32, 1, 0o600)
    assert lib.shmctl(other, 0, None) == 0
    if sys.argv[1:] == ["filtered"]:
        get(key, 0, 0x100000100, errno.EACCES)
    else:
        assert get(key, 0, 0x100000100) == segment
    assert get(key | (3 << 32), 4097, 0o600) == segment
    with ThreadPoolExecutor(max_workers=4) as group:
        assert sum(group.map(worker, [segment] * 8)) == 136
    child = os.fork()
    if child == 0:
        assert worker(segment) == 17
        os._exit(0)
    assert os.waitpid(child, 0) == (child, 0)
finally:
    assert lib.shmctl(segment, 0, None) == 0
get(key, 0, 0, errno.ENOENT)
print("shmget passed")
