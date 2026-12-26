"""Compare raw amd64 dirents across both ABIs and one shared cursor."""
import ctypes
import errno
import os
import struct
import tempfile


lib = ctypes.CDLL(None, use_errno=True)


def read(nr, fd, size, error=None):
    buf = (ctypes.c_ubyte * (size + 2))()
    buf[0] = buf[size + 1] = 0xa5
    n = lib.syscall(nr, fd, ctypes.byref(buf, 1), size)
    assert buf[0] == buf[size + 1] == 0xa5
    if error is not None:
        assert n == -1 and ctypes.get_errno() == error
        return
    assert 0 <= n <= size, (n, ctypes.get_errno())
    data = bytes(buf[1:n + 1])
    rows = []
    pos = 0
    while pos < n:
        ino, cookie, length = struct.unpack_from("<QqH", data, pos)
        assert 24 <= length <= n - pos and not length % 8
        end = pos + length
        if nr == 78:
            kind, payload = data[end - 1], data[pos + 18:end - 1]
        else:
            kind, payload = data[pos + 18], data[pos + 19:end]
        name, nul, padding = payload.partition(b"\0")
        assert name and nul and not any(padding)
        rows.append((name, ino, cookie, length, kind))
        pos = end
    return rows


with tempfile.TemporaryDirectory() as root:
    directory = os.open(root, os.O_DIRECTORY)
    alias = os.dup(directory)
    names = {b".": 4, b"..": 4, b"sub": 4, b"link": 10}
    os.mkdir("sub", dir_fd=directory)
    os.symlink("sub", "link", dir_fd=directory)
    for i in (*range(1, 33), 255):
        name = b"\xff" + b"a" * (i - 1)
        names[name] = 8
        os.close(os.open(name, os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory))
    baseline = read(217, directory, 65536)
    assert len(baseline) == len(names)
    assert {row[0]: row[4] for row in baseline} == names
    path = os.open(root, os.O_PATH)
    file = os.open(b"\xff", os.O_RDONLY, dir_fd=directory)
    for nr in (78, 217):
        read(nr, path, 4096, errno.EBADF)
        read(nr, file, 4096, errno.ENOTDIR)
        assert not read(nr, alias, 4096)
        assert os.lseek(alias, 0, 0) == 0
        for size in (0, 23):
            read(nr, directory, size, errno.EINVAL)
        assert read(nr, alias, 65536) == baseline
    assert os.lseek(directory, 0, 0) == 0
    for i, row in enumerate(baseline):
        fd = alias if i % 2 else directory
        nr = 217 if i % 2 else 78
        read(nr, fd, row[3] - 1, errno.EINVAL)
        assert read(nr, fd, row[3]) == [row]
        assert os.lseek(alias, 0, 1) == row[2]
    assert not read(78, directory, 65536)
    for fd in (file, path, alias, directory):
        os.close(fd)

print("directory records passed")
