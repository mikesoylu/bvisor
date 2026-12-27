"""A writable open on a volatile root copies up and retains its own data."""
import ctypes
import errno
import fcntl
import os
import struct
import sys

image = os.open("/lower", os.O_RDONLY)
assert os.pread(image, 8, 0) == b"original"
duplicate = os.dup(image)
for n in range(8):
    assert os.lseek(image, 0, 0) == 0
    a, b = bytearray(2), bytearray(6)
    assert os.preadv(duplicate, [a, b], 0) == 8 and a + b == b"original"
    assert os.lseek(image, 0, 1) == 0
    assert os.read(image, 2) == b"or"
    assert os.readv(duplicate, [b]) == 6 and b == b"iginal"
    assert os.lseek(image, 0, 1) == 8
    assert os.pread(duplicate, 8, 8) == b""
assert os.lseek(duplicate, 0, 0) == 0
os.close(duplicate)
for path in ("/lower", "/created", *sys.argv[1:]):
    fd = os.open(path, os.O_RDWR | os.O_CREAT | (os.O_TRUNC if path in sys.argv[1:] else 0), 0o600)
    alias = os.dup(fd)
    if path == "/lower":
        assert os.pread(fd, 32, 0) == b"original"
    assert os.pwrite(alias, b"12345678", 0) == 8
    assert os.lseek(fd, 0, 1) == 0
    for n in range(8):
        assert os.pwritev(fd, [b"AB", b"c", bytes([n])], 1) == 4
        assert os.pread(alias, 8, 0) == b"1ABc" + bytes([n]) + b"678"
        assert os.lseek(alias, 0, 0) == 0
        a, b = bytearray(3), bytearray(2)
        assert os.readv(fd, [a, b]) == 5 and a + b == b"1ABc" + bytes([n])
        assert os.lseek(alias, 0, 1) == 5
        assert os.writev(alias, [b"6", b"78"]) == 3
        assert os.lseek(fd, 0, 1) == 8
    assert os.pwrite(fd, b"y" * 8193, 0) == 8193
    assert os.pread(alias, 65536, 0) == b"y" * 8193
    assert os.pwrite(fd, b"x" * 8192, 0) == 8192
    assert os.pread(alias, 65536, 0) == b"x" * 8192 + b"y"
    second = os.open(path, os.O_RDONLY)
    assert os.pread(second, 3, 8191) == b"xy"
    try:
        os.pwrite(second, b"-", 0)
    except OSError as exc:
        assert exc.errno == errno.EBADF
    else:
        raise AssertionError("read-only handle accepted write")
    if path not in sys.argv[1:]:
        os.rename(path, path + ".moved")
        with open(path, "wb") as replacement:
            replacement.write(b"other")
        os.unlink(path + ".moved")
        assert os.fstat(fd).st_nlink == 0
        assert os.pread(second, 3, 8191) == b"xy"
    os.close(second)
    os.close(fd)
    fcntl.fcntl(alias, fcntl.F_SETFL, os.O_APPEND)
    assert os.pwrite(alias, b"end", 0) == 3
    assert os.pread(alias, 16, 8191) == b"xyend"
    assert os.lseek(alias, 0, 1) == 8
    if path not in sys.argv[1:]:
        # Apply overrides on the original, now unlinked description.
        noappend = getattr(os, "RWF_NOAPPEND", 32)
        assert os.pwritev(alias, [b"A", b"B"], 1, noappend | os.RWF_DSYNC) == 2
        assert os.lseek(alias, 0, 1) == 8
        assert os.pwritev(alias, [b"C", b"D"], -1, noappend) == 2
        assert os.lseek(alias, 0, 1) == 10
        assert fcntl.fcntl(alias, fcntl.F_GETFL) & os.O_APPEND
        assert os.pread(alias, 10, 0) == b"xABxxxxxCD"
        fcntl.fcntl(alias, fcntl.F_SETFL, 0)
        assert os.pwritev(alias, [b"E", b"F"], 1, os.RWF_APPEND | os.RWF_SYNC) == 2
        assert os.lseek(alias, 0, 1) == 10
        assert os.pwritev(alias, [b"G", b"H"], -1, os.RWF_APPEND) == 2
        assert os.lseek(alias, 0, 1) == 8200
        assert not fcntl.fcntl(alias, fcntl.F_GETFL) & os.O_APPEND
        assert os.pread(alias, 16, 8191) == b"xyendEFGH"
        # One worker request for each of the 64 KiB writes. A larger
        # request still runs in the caller on the same open description.
        chunk = bytes(range(256)) * 256
        assert os.pwrite(alias, chunk + b"!", 0) == 65537
        assert os.pwrite(alias, chunk[::-1], 0) == 65536
        assert os.pread(alias, 65536, 0) == chunk[::-1]
        assert os.pwritev(alias, [chunk[:5], b"", chunk[5:]], 0, os.RWF_APPEND) == 65536
        assert os.pread(alias, 65536, 65537) == chunk
        assert os.pread(alias, 1, 65536) == b"!"
        assert os.lseek(alias, 0, 1) == 8200
    os.close(alias)
# A read-only description can resolve the copied-up inode on a
# subsequent read. Compare against its native current-offset view.
prior = os.pread(image, 8, 0)
assert prior in (b"original", chunk[-8:][::-1]) and os.read(image, 8) == prior, prior
os.close(image)
# Independent writable opens acquire independent lock identities even
# after copy-up and unlink. A dup continues to identify the first open.
lib = ctypes.CDLL(None, use_errno=True)
lib.fallocate.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_longlong, ctypes.c_longlong]
layout = "=hh4xqqi4x"
lock = struct.pack(layout, fcntl.F_WRLCK, os.SEEK_SET, 2, 8, 0)
unlock = struct.pack(layout, fcntl.F_UNLCK, os.SEEK_SET, 2, 8, 0)
fd = os.open("/controls", os.O_RDWR)
other = os.open("/controls", os.O_RDWR)
alias = os.dup(fd)
os.close(fd)
for n in range(8):
    if n == 4:
        os.unlink("/controls")
    os.ftruncate(alias, 16)
    assert os.fstat(other).st_size == 16
    assert os.lseek(other, 0, 0) == 0 and os.write(other, b"x" * 16) == 16
    assert lib.fallocate(alias, 1, 32, 4096) == 0, ctypes.get_errno()
    assert os.fstat(other).st_size == 16
    assert lib.fallocate(alias, 0, 0, 8192) == 0, ctypes.get_errno()
    assert os.fstat(other).st_size == 8192
    assert lib.fallocate(alias, 3, 2, 8) == 0, ctypes.get_errno()
    os.lseek(other, 0, 0)
    assert os.read(other, 16) == b"xx" + b"\x00" * 8 + b"x" * 6
    fcntl.flock(alias, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        fcntl.flock(other, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        pass
    else:
        raise AssertionError("expected lock conflict")
    fcntl.flock(alias, fcntl.LOCK_UN)
    fcntl.fcntl(alias, fcntl.F_OFD_SETLK, lock)
    conflict = struct.unpack(layout, fcntl.fcntl(other, fcntl.F_OFD_GETLK, lock))
    assert conflict == (fcntl.F_WRLCK, os.SEEK_SET, 2, 8, -1), conflict
    assert struct.unpack(layout, fcntl.fcntl(alias, fcntl.F_OFD_GETLK, lock))[0] == fcntl.F_UNLCK
    fcntl.fcntl(alias, fcntl.F_OFD_SETLK, unlock)
# A copy must use the unlinked source description and the exact
# write-only destination. Copy with both explicit and shared offsets.
dest = os.open("/destination", os.O_CREAT | os.O_WRONLY, 0o600)
reader, writer = os.pipe2(os.O_NONBLOCK)
for n in range(8):
    assert os.copy_file_range(alias, dest, 16, 0, n * 32) == 16
    os.lseek(dest, n * 32 + 16, 0)
    assert os.sendfile(dest, alias, 0, 16) == 16
    assert os.lseek(dest, 0, 1) == n * 32 + 32
    assert os.sendfile(writer, alias, 0, 16) == 16
    assert os.read(reader, 16) == b"xx" + b"\x00" * 8 + b"x" * 6
    assert os.splice(alias, writer, 16, offset_src=0) == 16
    assert os.splice(reader, dest, 16, offset_dst=n * 32) == 16
    assert os.lseek(dest, 0, 1) == n * 32 + 32
assert os.lseek(alias, 0, 1) == 0
for item in (reader, writer, dest):
    os.close(item)
with open("/destination", "rb") as stream:
    assert stream.read() == (b"xx" + b"\x00" * 8 + b"x" * 6) * 16
os.close(other)
os.close(alias)

print("upper transfers passed")
