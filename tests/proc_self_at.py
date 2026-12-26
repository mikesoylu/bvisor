"""A proc directory handle is distinct from its number and from an ordinary directory."""
import ctypes
import errno
import os
import stat
import tempfile
import threading

lib = ctypes.CDLL(None, use_errno=True)
lib.syscall.restype = ctypes.c_long
flags = os.O_PATH | os.O_DIRECTORY
proc = os.open("/proc", flags)
leader = os.open("self", flags, dir_fd=proc)
entries = os.open("fd", flags, dir_fd=leader)
info = os.open("fdinfo", flags, dir_fd=leader)
pid = str(os.getpid())
assert os.readlink("self", dir_fd=proc) == pid
assert stat.S_ISLNK(os.stat("thread-self", dir_fd=proc, follow_symlinks=False).st_mode)


def verify(base, name, slot, expected):
    assert os.readlink(name, dir_fd=base) == expected
    assert os.stat(name, dir_fd=base) == os.fstat(slot)
    assert stat.S_ISLNK(os.stat(name, dir_fd=base, follow_symlinks=False).st_mode)
    out = ctypes.create_string_buffer(4)
    assert lib.syscall(267, base, os.fsencode(name), out, 3) == 3
    assert out.raw == os.fsencode(expected)[:3] + b"\0"


with tempfile.TemporaryDirectory(dir="/tmp") as root:
    original, other = root + "/a", root + "/b"
    slot = os.open(original, os.O_RDWR | os.O_CREAT, 0o600)
    os.write(slot, b"abc")
    with open(other, "wb") as f:
        f.write(b"replacement")
    leaf = str(slot)
    for _ in range(8):
        verify(proc, "self/fd/" + leaf, slot, original)
        verify(proc, "thread-self/fd/" + leaf, slot, original)
        verify(leader, "fd/" + leaf, slot, original)
        verify(entries, leaf, slot, original)
        assert os.stat(leaf, dir_fd=info) == os.stat("/proc/self/fdinfo/" + leaf)
        assert os.stat("status", dir_fd=leader) == os.stat("/proc/self/status")
    finished = []

    def worker():
        current = os.open("/proc/thread-self/fd", flags)
        assert lib.syscall(436, slot, slot, 2) == 0
        changed = os.open(other, os.O_RDONLY)
        if changed != slot:
            os.dup2(changed, slot)
            os.close(changed)
        assert os.readlink(leaf, dir_fd=entries) == original
        verify(current, leaf, slot, other)
        verify(proc, "thread-self/fd/" + leaf, slot, other)
        os.close(current)
        os.close(slot)
        finished.append(True)

    thread = threading.Thread(target=worker)
    thread.start()
    thread.join()
    assert finished == [True]
    # Reuse the same directory slot. No spelling or slot cache may
    # substitute a process view for a regular directory.
    ordinary = os.open(root, flags)
    os.symlink("literal", leaf, dir_fd=ordinary)
    os.dup2(ordinary, entries)
    assert os.readlink(leaf, dir_fd=entries) == "literal"
    os.dup2(slot, entries)
    try:
        os.readlink(leaf, dir_fd=entries)
    except OSError as exc:
        assert exc.errno == errno.ENOTDIR
    else:
        raise AssertionError("regular file used for directory lookup")
    for fd in (ordinary, slot, entries, info, leader, proc):
        os.close(fd)
print("relative process links passed")
