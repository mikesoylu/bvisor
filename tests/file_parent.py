"""Check leading .. walks after directory moves, with scoped openat2 controls."""
import ctypes as c
import errno
import os
import tempfile

lib = c.CDLL(None, use_errno=True)


def scoped(anchor, mode, expected):
    how = (c.c_ulonglong * 3)(os.O_RDONLY, 0, mode)
    fd = lib.syscall(437, anchor, b"../data", how, c.sizeof(how))
    if isinstance(expected, int):
        assert fd == -1 and c.get_errno() == expected, (fd, c.get_errno())
    else:
        assert fd >= 0 and os.read(fd, 10) == expected
        os.close(fd)


with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
    os.chdir(tmp)
    folder = b"dir-\xff (deleted)"
    os.mkdir(folder)
    os.mkdir("new")
    os.mkdir(folder + b"/child")
    with open("data", "wb") as f:
        f.write(b"top")
    for parent in (folder, b"new", folder + b"/child"):
        with open(parent + b"/data", "wb") as f:
            f.write(parent.split(b"/")[-1])
        os.symlink(b"data", parent + b"/alias")
    anchor = os.open(folder + b"/child", os.O_PATH | os.O_DIRECTORY)
    os.fchdir(anchor)
    for phase, target in enumerate((folder, b"new")):
        if phase:
            os.rename(b"../../" + folder + b"/child", b"../../new/child")
            os.mkdir(b"../../" + folder + b"/child")
        assert os.getcwdb() == os.fsencode(tmp) + b"/" + target + b"/child"
        os.mkdir("inner")
        for _ in range(12):
            assert os.readlink("../alias", dir_fd=anchor) == "data"
            assert os.stat("..").st_ino == os.stat(b"../../" + target).st_ino
            assert os.stat("../data", dir_fd=anchor).st_size == len(target)
            with open("..///alias", "rb") as f:
                assert f.read() == target
            with open("../../data", "rb") as f:
                assert f.read() == b"top"
            assert os.stat("./..//data", dir_fd=anchor).st_size == len(target)
            assert os.readlink("./inner///../../alias") == "data"
            with open("inner/../../..///data", "rb") as f:
                assert f.read() == b"top"
        os.rmdir("inner")
        for missing, expected in (("inner/../../data", errno.ENOENT), ("data/../../data", errno.ENOTDIR)):
            try:
                os.stat(missing, dir_fd=anchor)
            except OSError as exc:
                assert exc.errno == expected
            else:
                raise AssertionError(missing)
        scoped(anchor, 8, errno.EXDEV)  # RESOLVE_BENEATH
        scoped(anchor, 16, b"child")  # RESOLVE_IN_ROOT
        out = os.open("../out", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=anchor)
        assert os.write(out, b"file") == 4
        os.close(out)
        os.rename("../out", "../done", src_dir_fd=anchor, dst_dir_fd=anchor)
        assert os.stat(b"../../" + target + b"/done").st_size == 4
        os.unlink("../done", dir_fd=anchor)
    os.chdir("/")
    with open(os.open("../../data", os.O_RDONLY, dir_fd=anchor), "rb") as f:
        assert f.read() == b"top"
    os.close(anchor)
print("parent lookups passed")
