"""Synchronous file transfers up to the Linux iovec limit."""
import ctypes
import errno
import os

libc = ctypes.CDLL(None, use_errno=True)
fd = os.memfd_create("file-vectors")
alias = os.dup(fd)
counts = (1, 2, 64, 65, 128, 511, 1023, 1024)
for count in counts:
    size = 65536 // count
    payload = [bytes((n % 251,)) * size for n in range(count)]
    data = b"".join(payload)
    os.ftruncate(fd, 0)
    os.lseek(fd, 0, 0)
    assert os.pwritev(alias, payload, 0) == len(data)
    assert os.lseek(fd, 0, 1) == 0
    buffers = [bytearray(size) for _ in range(count)]
    assert os.readv(fd, buffers) == len(data)
    assert b"".join(buffers) == data
    assert os.lseek(alias, 0, 1) == len(data)
    assert os.writev(alias, payload[::-1]) == len(data)
    assert os.lseek(fd, 0, 1) == 2 * len(data)
    assert os.preadv(fd, buffers, len(data)) == len(data)
    assert b"".join(buffers) == b"".join(payload[::-1])
    assert os.lseek(alias, 0, 1) == 2 * len(data)

# Overlapping output is applied in vector order. The final unread
# suffix must remain unchanged when the file runs out mid-vector.
os.ftruncate(fd, 0)
src = [bytes((n % 251,)) for n in range(1024)]
assert os.pwritev(fd, src, 0) == 1024
one = bytearray(1)
assert os.preadv(alias, [one] * 1024, 0) == 1024
assert one == src[-1]
short = [bytearray(b"++") for _ in range(1024)]
assert os.preadv(alias, short, 1) == 1023
assert b"".join(short) == b"".join(src[1:]) + b"+" * 1025
assert os.preadv(alias, [one, *([bytearray()] * 1023)], 0) == 1
assert one == src[0]

# A bad final destination returns the completed prefix once. A bad
# first destination must not advance a shared position or consume data.
vectors = (ctypes.c_ulong * 2048)()
output = ctypes.create_string_buffer(1024)
for n in range(1024):
    vectors[2*n] = ctypes.addressof(output) + n
    vectors[2*n+1] = 1
vectors[2046] = 1
assert libc.preadv(fd, vectors, 1024, ctypes.c_longlong(0)) == 1023
assert output.raw == b"".join(src[:-1]) + b"\x00"
vectors[0] = 1
os.lseek(fd, 0, 0)
assert libc.readv(fd, vectors, 1024) == -1 and ctypes.get_errno() == errno.EFAULT
assert os.lseek(alias, 0, 1) == 0
for call in (libc.writev, libc.readv):
    assert call(fd, vectors, 1025) == -1 and ctypes.get_errno() == errno.EINVAL
    assert os.lseek(alias, 0, 1) == 0

# The total crosses 64 KiB even though each vector is small.
large = [b"a" * 64] * 1023 + [b"b" * 65]
assert os.writev(fd, large) == 65537
assert os.read(fd, 1) == b""
assert os.pread(alias, 66, 65537 - 66) == b"a" + b"b" * 65

# The pipe service keeps its smaller atomic write limit.
r, w = os.pipe2(os.O_NONBLOCK)
assert os.writev(w, src) == 1024
pieces = [bytearray(1) for _ in range(1024)]
assert os.readv(r, pieces) == 1024
assert pieces == src
for item in r, w, fd, alias:
    os.close(item)
print("wide transfers passed")
