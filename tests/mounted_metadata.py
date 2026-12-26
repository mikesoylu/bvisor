"""Status, links and shared directory positions on a read-only input."""
import ctypes as c
import os
import stat
import struct

lib = c.CDLL(None, use_errno=True)
base = b"/input/records"
raw = b"data-\xff"
anchor = os.open(base, os.O_PATH | os.O_DIRECTORY)
listing = os.open(b".", os.O_DIRECTORY, dir_fd=anchor)
alias = os.dup(listing)
target = os.stat(raw, dir_fd=anchor)
os.fchdir(anchor)


def lookups():
    assert os.getcwdb() == base
    assert os.readlink(b"link", dir_fd=anchor) == raw
    assert stat.S_ISLNK(os.lstat("link").st_mode)
    assert os.access(raw, os.R_OK, dir_fd=anchor)
    assert not os.access(raw, os.X_OK, dir_fd=anchor)
    assert os.stat(b"link") == target
    assert os.stat(base + b"/" + raw) == target
    buf = c.create_string_buffer(256)
    assert lib.syscall(332, anchor, raw, 0, 0x7ff, buf) == 0, c.get_errno()
    assert struct.unpack_from("Q", buf, 32)[0] == target.st_ino


for _ in range(16):
    lookups()
pid = os.fork()
if not pid:
    lookups()
    os.chdir("..")
    assert os.getcwdb() == b"/input"
    assert os.stat(b"link", dir_fd=anchor) == target
    os._exit(0)
assert os.waitpid(pid, 0) == (pid, 0)
lookups()

buf = c.create_string_buffer(40)
for _ in range(10):
    os.lseek(listing, 0, os.SEEK_SET)
    names = []
    for fd in [alias, listing] * 4:
        size = lib.syscall(217, fd, buf, len(buf))
        if size == 0:
            break
        assert size >= 24 and size == struct.unpack_from("H", buf, 16)[0], (size, c.get_errno())
        names.append(buf.raw[19:size].split(b"\0", 1)[0])
    assert sorted(names) == [b".", b"..", raw, b"link"], names
os.chdir("/")
assert os.getcwdb() == b"/"
for fd in (alias, listing, anchor):
    os.close(fd)
print("mounted metadata passed")
