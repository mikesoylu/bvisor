"""Exercise descriptor reuse across the first tracked operation."""
import ctypes
import errno
import fcntl
import os
import select
import stat
import sys
import tempfile
import threading


lib = ctypes.CDLL(None, use_errno=True)


def filter_count():
    with open("/proc/self/status") as status:
        return next(int(row.split()[1]) for row in status if row.startswith("Seccomp_filters:"))


def check_filter():
    # The launcher's right to install filters never belongs to the app.
    for flags in (0, 1, 8):
        assert lib.syscall(317, 1, flags, None) == -1 and ctypes.get_errno() == errno.EPERM
    assert lib.prctl(22, 2, None, 0, 0) == -1 and ctypes.get_errno() == errno.EPERM


def redirect():
    src = os.open("/proc/self/status", os.O_RDONLY)
    saved = fcntl.fcntl(0, fcntl.F_DUPFD, 10)
    fcntl.fcntl(saved, fcntl.F_SETFD, fcntl.FD_CLOEXEC)
    assert not os.get_inheritable(saved)
    os.close(0)
    os.dup2(src, 0)
    os.close(src)
    assert os.get_inheritable(0)
    assert os.read(0, 1) == b"N"
    os.dup2(saved, 0)
    os.close(saved)
    assert os.get_inheritable(0)


def pipe():
    r, w = os.pipe()
    alias = fcntl.fcntl(w, fcntl.F_DUPFD, 10)
    assert fcntl.fcntl(alias, fcntl.F_SETPIPE_SZ, 4096) == 4096
    os.close(w)
    os.write(alias, b"ok")
    os.close(alias)
    assert os.read(r, 2) == b"ok" and os.read(r, 1) == b""
    os.close(r)


def pipeline():
    # Stream from an exec'd writer to a newly created file. Exercise
    # short reads, a non-page-aligned tail, EOF and reusing the slot.
    data = bytes(range(256)) * 4096 + b"end"
    r, w = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(r)
        os.dup2(w, 1)
        os.close(w)
        os.execv(sys.executable, [sys.executable, "-ISB", "-c",
                 "import sys; sys.stdout.buffer.write(bytes(range(256))*4096 + b'end')"])

    os.close(w)
    events = select.poll()
    events.register(r, select.POLLIN)
    with tempfile.TemporaryDirectory(dir="/tmp") as directory:
        path = directory + "/out"
        flags = os.O_RDWR | os.O_CREAT | os.O_EXCL
        file = os.open(path, flags, 0o600)
        assert not os.get_inheritable(file)
        while True:
            assert events.poll(2000)
            part = os.read(r, 4096)
            if not part:
                break
            assert os.write(file, part) == len(part)
        assert os.waitpid(child, 0) == (child, 0)
        os.close(r)
        assert os.fstat(file).st_size == len(data)
        assert os.lseek(file, 0, os.SEEK_SET) == 0
        assert os.read(file, len(data)) == data
        os.close(file)
        os.symlink(path, path + ".link")
        for target in (path, path + ".link"):
            try:
                os.open(target, flags | os.O_TRUNC, 0o600)
            except FileExistsError:
                pass
            else:
                raise AssertionError("exclusive create replaced an existing file")
        assert os.stat(path).st_size == len(data)
    fd = os.open("/dev/null", os.O_RDONLY)
    assert fd == r and stat.S_ISCHR(os.fstat(fd).st_mode) and os.read(fd, 4096) == b""
    os.close(fd)


initial = filter_count()
check_filter()
for _ in range(16):
    redirect()

assert filter_count() == initial
mode = sys.argv[1]
if mode == "pipe":
    pipe()
elif mode == "pipeline":
    pipeline()
elif mode == "fork":
    pid = os.fork()
    if pid == 0:
        check_filter()
        redirect()
        pipe()
        os._exit(0)
    assert os.waitpid(pid, 0) == (pid, 0)
elif mode == "thread":
    done = []
    def peer():
        check_filter()
        redirect()
        done.append(True)

    worker = threading.Thread(target=peer)
    worker.start()
    worker.join()
    assert done
elif mode == "aio":
    ctx = ctypes.c_ulong()
    assert lib.syscall(206, 2, ctypes.byref(ctx)) == 0, ctypes.get_errno()
    assert lib.syscall(207, ctx) == 0, ctypes.get_errno()
else:
    assert mode == "queue"
    assert lib.syscall(244, -1, None) == -1 and ctypes.get_errno() == errno.EBADF

expected = initial + int(sys.argv[2])
assert filter_count() == expected, (mode, initial, expected, filter_count())
check_filter()
redirect()
if mode != "thread":
    pipe()
assert filter_count() == expected
print("descriptor lifetime passed")
