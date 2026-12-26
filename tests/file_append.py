"""Per-call append and offset rules survive concurrent writers and aliases."""
import errno
import fcntl
import os
import tempfile

NOAPPEND = getattr(os, "RWF_NOAPPEND", 0x20)


def exercise(file):
    alias = os.dup(file)
    os.write(file, b"abcd")
    os.lseek(alias, 1, 0)
    fcntl.fcntl(file, fcntl.F_SETFL, os.O_APPEND)
    assert os.pwritev(file, [b"B", b"C"], 1, NOAPPEND | os.RWF_DSYNC) == 2
    assert os.lseek(alias, 0, 1) == 1
    assert os.pwritev(alias, [b"1", b"2"], -1, NOAPPEND) == 2
    assert os.lseek(file, 0, 1) == 3
    assert fcntl.fcntl(alias, fcntl.F_GETFL) & os.O_APPEND
    assert os.pread(file, 16, 0) == b"a12d"
    fcntl.fcntl(alias, fcntl.F_SETFL, 0)
    assert os.pwritev(alias, [b"+", b"e"], 0, os.RWF_APPEND | os.RWF_SYNC) == 2
    assert os.lseek(file, 0, 1) == 3
    assert os.pwritev(file, [b"+", b"f"], -1, os.RWF_APPEND) == 2
    assert os.lseek(alias, 0, 1) == 8
    assert not (fcntl.fcntl(file, fcntl.F_GETFL) & os.O_APPEND)
    assert os.pread(alias, 16, 0) == b"a12d+e+f"
    try:
        os.pwritev(file, [b"x"], 0, NOAPPEND | os.RWF_APPEND)
    except OSError as exc:
        assert exc.errno == errno.EINVAL
    else:
        raise AssertionError("conflicting flags")
    child = os.fork()
    for index in range(32):
        record = bytes([int(bool(child))]) + bytes([index]) * 63
        assert os.pwritev(alias, [record[:4], record[4:]], 0, os.RWF_APPEND) == len(record)
    if not child:
        os._exit(0)
    assert os.waitpid(child, 0) == (child, 0)
    assert os.lseek(file, 0, 1) == 8
    data = os.read(file, 8192)
    assert len(data) == 4096
    records = {data[i:i + 64] for i in range(0, len(data), 64)}
    assert records == {bytes([writer]) + bytes([i]) * 63 for writer in range(2) for i in range(32)}
    os.close(alias)
    os.close(file)


with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
    exercise(os.open(tmp + "/out", os.O_CREAT | os.O_RDWR | os.O_EXCL, 0o600))
exercise(os.memfd_create("append"))
print("append overrides passed")
