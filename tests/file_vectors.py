"""Current-offset shmem vectors, including faults and descriptor sharing."""
import ctypes as c
import errno
import mmap
import os
import sys
import tempfile
import threading

lib = c.CDLL(None, use_errno=True)
lib.syscall.restype = c.c_long
fd = os.memfd_create("vectors", os.MFD_ALLOW_SEALING)
other = os.dup(fd)
body = bytes(range(256)) * 262
assert os.write(fd, body) == len(body)


def position(where):
    assert os.lseek(other, 0, os.SEEK_CUR) == where


for n in [1, 2, 3, 5, 7, 16, 41, 63, 64, 65]:
    os.lseek(fd, 257, 0)
    pieces = [bytearray(i + 1) for i in range(n)]
    size = n * (n + 1) // 2
    assert os.readv(other, pieces) == size
    position(257 + size)
    assert b''.join(pieces) == body[257:257 + size]
    assert os.writev(fd, pieces) == size
    position(257 + size * 2)
    assert os.pread(other, size, 257 + size) == b''.join(pieces)
    os.pwrite(fd, body[257 + size:257 + size * 2], 257 + size)

os.lseek(fd, -3, os.SEEK_END)
tail = [bytearray(1), bytearray(3)]
assert os.readv(other, tail) == 3
assert b''.join(tail) == body[-3:] + b'\0'
assert os.readv(fd, tail) == 0
position(len(body))
assert os.readv(fd, []) == os.writev(fd, []) == 0
os.lseek(other, 0, 0)
left, right = bytearray(5), bytearray(6)
vectors = (c.c_ulonglong * 4)(c.addressof(c.c_char.from_buffer(left)), 5,
                               c.addressof(c.c_char.from_buffer(right)), 6)
for i in range(4):
    # preadv2 offset -1 uses the shared file position.
    assert lib.syscall(327, fd, vectors, 2, c.c_long(-1), 0, 0) == 11
    assert left + right == body[i * 11: i * 11 + 11]
    position((i + 1) * 11)

with mmap.mmap(-1, 8192, flags=mmap.MAP_PRIVATE) as area:
    start = c.addressof(c.c_char.from_buffer(area))
    second = c.c_void_p(start + 4096)
    assert lib.mprotect(second, 4096, 0) == 0
    for nr in [19, 20]:
        os.lseek(fd, 0, 0)
        bad = (c.c_ulonglong * 4)(start, 4096, start + 4096, 16)
        assert lib.syscall(nr, fd, bad, 2) == 4096
        position(4096)
        assert lib.syscall(nr, other, c.byref(bad, 16), 1) == -1 and c.get_errno() == errno.EFAULT
        position(4096)
        assert area[:4096] == body[:4096]
    assert lib.mprotect(second, 4096, 3) == 0

# Concurrent aliases must advance the shared offset exactly once per
# completed vector and never interleave an individual writev.
if "private" in sys.argv:
    os.ftruncate(fd, 0)
    os.lseek(fd, 0, 0)
else:
    # Use a normal tmpfs file when Linux owns these writes. Two
    # concurrent host writev calls on a memfd can lose a position update.
    os.close(other)
    os.close(fd)
    with tempfile.TemporaryDirectory(dir="/tmp") as parent:
        fd = os.open(parent + "/shared", os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
    other = os.dup(fd)
ready = threading.Barrier(3)


def write_records(target, ch):
    ready.wait()
    for n in range(80):
        assert os.writev(target, [ch * 3, ch * 4, ch * 5]) == 12


writers = [threading.Thread(target=write_records, args=pair) for pair in [(fd, b'A'), (other, b'B')]]
for t in writers:
    t.start()
ready.wait()
for t in writers:
    t.join()
position(160 * 12)
raw = os.pread(fd, 160 * 12, 0)
records = [raw[i:i + 12] for i in range(0, len(raw), 12)]
assert records.count(b'A' * 12) == records.count(b'B' * 12) == 80
os.close(fd)
os.close(other)
print("current file vectors passed")
