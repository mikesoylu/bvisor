"""Guest checks for the Linux x86-64 ABI. Pass 'guest' for policy-specific checks."""
import ctypes as c
import errno
import os
import resource
import signal
import stat
import sys
import tempfile
import threading
import time

lib = c.CDLL(None, use_errno=True)
lib.syscall.restype = c.c_long
guest = sys.argv[1:] == ["guest"]


def syscall(nr, *args, error=None):
    c.set_errno(0)
    result = lib.syscall(nr, *args)
    if error is None:
        assert result >= 0, (nr, args, result, c.get_errno())
    else:
        assert (result, c.get_errno()) == (-1, error), (nr, args, result, c.get_errno())
    return result


def owner_queries():
    import mmap
    import socket
    from fcntl import F_DUPFD_CLOEXEC, fcntl

    reader, writer = os.pipe()
    memory = os.memfd_create("unset-owner")
    path = os.open("/", os.O_PATH)
    duplicate = fcntl(reader, F_DUPFD_CLOEXEC, 520 if resource.getrlimit(resource.RLIMIT_NOFILE)[0] > 520 else 32)
    try:
        for command in (9, 11, 16, 17, 1025):
            for invalid in (path, -1):
                syscall(72, invalid, command, 1, error=errno.EBADF)
        with socket.socket() as tcp, socket.socket(socket.AF_UNIX) as local:
            for fd in (reader, writer, duplicate, memory, tcp.fileno(), local.fileno()):
                assert syscall(72, fd, 9, 1) == 0
                assert syscall(72, fd, 11, 1) == 0
                assert syscall(72, fd, 1025, 1) == 2
                for command in (16, 17):
                    owner = (c.c_int * 3)(-1, -1, 99)
                    assert syscall(72, fd, c.c_ulong(2**32 | command), owner) == 0
                    assert list(owner) == [0, 0, 99], (fd, command, list(owner))
                    syscall(72, fd, command, 1, error=errno.EFAULT)
        # Linux writes each UID even if the other field is inaccessible.
        page = mmap.PAGESIZE
        with mmap.mmap(-1, page * 2, flags=mmap.MAP_PRIVATE) as output:
            base = c.addressof(c.c_char.from_buffer(output))
            for denied in (0, page):
                output[page-4:page+4] = b"x" * 8
                addr = c.c_void_p(base + denied)
                assert lib.mprotect(addr, page, mmap.PROT_READ) == 0
                syscall(72, memory, 17, c.c_void_p(base + page - 4), error=errno.EFAULT)
                assert lib.mprotect(addr, page, mmap.PROT_READ | mmap.PROT_WRITE) == 0
                assert output[page-4:page+4] == (b"xxxx" + bytes(4) if denied == 0 else bytes(4) + b"xxxx")
    finally:
        for fd in (reader, writer, duplicate, memory, path):
            os.close(fd)


def nodes():
    with tempfile.TemporaryDirectory(dir="/tmp") as folder:
        d = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        try:
            syscall(133, os.fsencode(folder + "/implicit"), 0o600, 0)
            os.mknod("regular", stat.S_IFREG | 0o600, dir_fd=d)
            os.mkfifo("fifo", dir_fd=d)
            for name in ("implicit", "regular"):
                assert stat.S_ISREG(os.stat(name, dir_fd=d).st_mode)
            assert stat.S_ISFIFO(os.stat("fifo", dir_fd=d).st_mode)
            r = os.open("fifo", os.O_NONBLOCK, dir_fd=d)
            w = os.open("fifo", os.O_WRONLY | os.O_NONBLOCK, dir_fd=d)
            os.write(w, b"guest")
            assert os.read(r, 5) == b"guest"
            os.close(r)
            os.close(w)
            syscall(259, d, b"fifo", stat.S_IFIFO | 0o600, 0, error=errno.EEXIST)
            if guest:
                for kind in (stat.S_IFBLK, stat.S_IFCHR, stat.S_IFSOCK, stat.S_IFDIR):
                    syscall(259, d, b"denied", kind | 0o600, 0, error=errno.EPERM)
                    syscall(133, os.fsencode(folder + "/denied"), kind, 0, error=errno.EPERM)
                assert "denied" not in os.listdir(d)
                syscall(133, b"/outside", stat.S_IFIFO, 0, error=errno.EROFS)
        finally:
            os.close(d)


def mount_context_errors():
    # No mount privilege. Invalid scalar flags still take precedence.
    for flags in (0, 1, 2, 1 << 31):
        arg = c.c_ulong((1 << 32) | flags)
        err = errno.EPERM if flags <= 1 else errno.EINVAL
        syscall(430, None, arg, error=err)
        syscall(432, -1, arg, 0, error=err)
    for flags in (0, 0x70, 0x7f, 0x80, 0x100000):
        syscall(432, -1, 0, flags, error=errno.EPERM if flags <= 0x7f else errno.EINVAL)
    for flags in (0, 0x11, 0x22, 0x44, 0x77, 8, 0x80, 0x100):
        syscall(429, -1, None, -1, None, flags, error=errno.EINVAL if flags & ~0x77 else errno.EPERM)

    fd = os.open("/tmp", os.O_PATH)
    try:
        for op in (0, 1, 6, 0xffffffff):
            syscall(431, fd, op, None, None, 0, error=errno.EINVAL)
            syscall(431, -1, op, None, None, 0, error=errno.EBADF)
        def split_table():
            syscall(272, 0x400)  # CLONE_FILES
            os.close(fd)
            syscall(431, fd, 6, None, None, 0, error=errno.EBADF)
        with concurrent.futures.ThreadPoolExecutor(1) as executor:
            executor.submit(split_table).result()
        syscall(431, fd, 6, None, None, 0, error=errno.EINVAL)
    finally:
        os.close(fd)


def description_queries():
    # The queries are Linux 6.11 and 6.12 additions. Some older
    # hosts support only the open-description comparison.
    with tempfile.TemporaryDirectory(dir="/tmp") as folder:
        path = folder + "/identity"
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
        alias = os.dup(fd)
        independent = os.open(path, os.O_CREAT | os.O_RDONLY)
        handle = os.open(path, os.O_PATH)
        duplicate = os.dup(handle)
        try:
            os.unlink(path)
            assert syscall(72, fd, 1027, alias) == 1
            assert syscall(72, fd, 1027, fd) == 1
            assert syscall(72, alias, 1027, independent) == 0
            assert syscall(72, handle, 1027, duplicate) == 1
            assert syscall(72, handle, 1027, independent) == 0
            syscall(72, fd, 1027, -1, error=errno.EBADF)
            syscall(72, -1, 1027, fd, error=errno.EBADF)
            if lib.fcntl(fd, 1028, 0) == -1:
                assert c.get_errno() == errno.EINVAL
            else:
                assert syscall(72, fd, 1028, 0) == 1
                assert syscall(72, alias, 1028, 0) == 1
                assert syscall(72, independent, 1028, 0) == 0
                assert syscall(72, handle, 1028, 0) == 0
            if guest:
                for op in (8, 10, 15, 1024, 1026, 1029, 1031):
                    syscall(72, fd, op, 0, error=errno.EPERM)
        finally:
            for item in (fd, alias, independent, handle, duplicate):
                os.close(item)


def file_context():
    with tempfile.TemporaryDirectory(dir="/tmp") as folder:
        parent = os.getcwd()
        tree = syscall(428, -100, os.fsencode(folder), os.O_CLOEXEC | 0x800)
        try:
            assert not os.get_inheritable(tree)
            assert os.path.samestat(os.fstat(tree), os.stat(folder))
            os.symlink(".", "here", dir_fd=tree)
            link = syscall(428, tree, b"here", 0x100)
            try:
                assert stat.S_ISLNK(os.fstat(link).st_mode)
                assert os.get_inheritable(link)
            finally:
                os.close(link)
            empty = syscall(428, tree, b"", 0x1000)
            try:
                assert os.path.sameopenfile(empty, tree)
            finally:
                os.close(empty)
            syscall(428, tree, b"here", 0x8000, error=errno.EINVAL)
            syscall(428, tree, b"missing", 0, error=errno.ENOENT)
            if guest:
                for flags in (1, 0x8001, 1 | os.O_CLOEXEC):
                    syscall(428, tree, b".", flags, error=errno.EPERM)
                for flags in (0x80, 0x20000, 0x4000000, 0x10000600, 0x40000000, 1 << 32):
                    syscall(272, c.c_ulong(flags), error=errno.EPERM)
            # Keep the parent alive with the original cwd and descriptor.
            def child():
                assert syscall(272, c.c_ulong(0x600)) == 0
                os.chdir(folder)
                os.close(tree)
                return os.getcwd()
            import concurrent.futures
            with concurrent.futures.ThreadPoolExecutor(1) as executor:
                assert executor.submit(child).result() == folder
            assert os.getcwd() == parent
            assert os.readlink("here", dir_fd=tree) == "."
        finally:
            os.close(tree)


def timer():
    fd = syscall(283, time.CLOCK_MONOTONIC, os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        stamp = (c.c_long * 4)()
        assert syscall(287, fd, stamp) == 0 and not any(stamp)
        assert syscall(286, fd, 0, (c.c_long * 4)(2, 3, 60, 0), None) == 0
        assert syscall(287, fd, stamp) == 0
        assert stamp[:2] == [2, 3] and 0 < stamp[2] <= 60 and 0 <= stamp[3] < 10**9
        syscall(287, fd, None, error=errno.EFAULT)
        syscall(287, -1, stamp, error=errno.EBADF)
    finally:
        os.close(fd)


def credentials():
    assert syscall(135, 0xffffffff) == 0
    assert syscall(135, 0) == 0
    syscall(135, 0x40000, error=errno.EPERM)
    head, length = c.c_void_p(), c.c_size_t()
    syscall(274, 0, c.byref(head), c.byref(length))
    assert head.value and length.value == 24
    # PID 1 is the group leader and is a peer for every worker.
    peer = 1 if threading.get_native_id() != 1 else 0x7fffffff
    syscall(274, peer, c.byref(head), c.byref(length), error=errno.EPERM)
    syscall(274, 0, None, None, error=errno.EFAULT)
    header = (c.c_uint * 2)(0, 0)
    data = (c.c_uint * 6)()
    syscall(126, header, data, error=errno.EINVAL)
    assert list(header) == [0x20080522, 0]
    for version in (0x19980330, 0x20071026, 0x20080522):
        header[0] = version
        assert syscall(126, header, data) == 0
        for i in range(3 if version == 0x19980330 else 6):
            data[i] = 1
            syscall(126, header, data, error=errno.EPERM)
            data[i] = 0
    syscall(126, None, data, error=errno.EFAULT)
    syscall(126, header, None, error=errno.EFAULT)
    header[1] = threading.get_native_id()
    assert syscall(126, header, data) == 0
    header[1] += 1
    syscall(126, header, data, error=errno.EPERM)
    header[1] = 0
    assert syscall(125, header, data) == 0 and not any(data)


def copy_ranges():
    with tempfile.TemporaryDirectory(dir="/tmp") as folder:
        a, b = folder + "/a", folder + "/b"
        data = bytes(range(256)) * 64
        with open(a, "w+b", buffering=0) as src, open(b, "w+b", buffering=0) as dst:
            x, y = src.fileno(), dst.fileno()
            src.write(data)
            src.seek(11)
            dst.seek(4)
            assert os.copy_file_range(x, y, 61, 7, 23) == 61
            assert (src.tell(), dst.tell()) == (11, 4)
            assert os.pread(y, 84, 0) == bytes(23) + data[7:68]
            assert os.copy_file_range(x, y, 4097) == 4097
            assert (src.tell(), dst.tell()) == (4108, 4101)
            assert os.pread(y, 4097, 4) == data[11:4108]
            assert os.copy_file_range(x, y, 10, len(data) - 1) == 1
            assert os.copy_file_range(x, y, 10, len(data)) == 0
            assert dst.tell() == 4102 and src.tell() == 4108
            syscall(326, x, None, x, None, 3, 0, error=errno.EINVAL)
            syscall(326, x, c.c_void_p(1), y, None, 3, 0, error=errno.EFAULT)
            with open(b, "rb") as ro, open(a, "ab") as wo:
                syscall(326, x, None, ro.fileno(), None, 1, 0, error=errno.EBADF)
                syscall(326, wo.fileno(), None, y, None, 1, 0, error=errno.EBADF)
            if guest:
                syscall(326, x, None, y, None, 1, 1, error=errno.EPERM)
            old = resource.getrlimit(resource.RLIMIT_FSIZE)
            previous = signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            try:
                resource.setrlimit(resource.RLIMIT_FSIZE, (4105, old[1]))
                assert os.copy_file_range(x, y, 10) == 3
                syscall(326, x, None, y, None, 1, 0, error=errno.EFBIG)
                assert os.fstat(y).st_size == 4105
            finally:
                resource.setrlimit(resource.RLIMIT_FSIZE, old)
                signal.signal(signal.SIGXFSZ, previous)


def sync_ranges():
    with tempfile.TemporaryFile(dir="/tmp", buffering=0) as f:
        fd = f.fileno()
        payload = bytes(range(256)) * 63
        f.write(payload)
        f.seek(11)
        # runsc lacks WAIT_BEFORE without WAIT_AFTER.
        for flags in range(8) if guest else (0, 2, 4, 5, 6, 7):
            for offset, size in ((13, 4100), (3000, 0), (1 << 33, 64)):
                assert syscall(277, fd, c.c_long(offset), c.c_long(size), flags) == 0
        for offset, size, flags in ((-1, 0, 0), (0, -1, 0), (2**63 - 1, 2, 0),
                                    (0, 1, 8), (0, 0, 0x80000007)):
            syscall(277, fd, c.c_long(offset), c.c_long(size), flags, error=errno.EINVAL)
        syscall(277, -1, 0, 0, 7, error=errno.EBADF)
        assert f.tell() == 11 and os.pread(fd, len(payload), 0) == payload
        if guest:
            assert syscall(306, fd) == 0
            read, write = os.pipe()
            try:
                syscall(277, write, 0, 0, 7, error=errno.ESPIPE)
            finally:
                os.close(read)
                os.close(write)


def pipes():
    a, b = os.pipe()
    x, y = os.pipe()
    try:
        syscall(276, a, y, 5, 2, error=errno.EAGAIN)
        syscall(275, a, None, y, None, 5, 2, error=errno.EAGAIN)
        syscall(276, a, b, 3, 0, error=errno.EINVAL)
        if guest:
            syscall(276, a, y, 5, 8, error=errno.EPERM)
            syscall(275, a, None, y, None, 5, 8, error=errno.EPERM)
        with tempfile.TemporaryFile(dir="/tmp") as src, tempfile.TemporaryFile(dir="/tmp") as dst:
            src.write(b"alphabet")
            src.flush()
            assert os.splice(src.fileno(), b, 10, offset_src=2) == 6
            assert src.tell() == 8
            assert syscall(276, a, y, 4, 0) == 4
            assert os.read(x, 32) == b"phab"
            assert os.splice(a, dst.fileno(), 8, offset_dst=1) == 6
            assert dst.tell() == 0 and dst.read() == b"\x00phabet"
        os.close(b)
        b = -1
        assert syscall(276, a, y, 5, 0) == 0
        assert os.splice(a, y, 5) == 0
    finally:
        for fd in (a, b, x, y):
            if fd >= 0:
                os.close(fd)


def pidfd_self():
    task = os.pidfd_open(os.getpid())
    fd = os.memfd_create("shared-offset")
    try:
        os.write(fd, b'one-two')
        os.lseek(fd, 0, os.SEEK_SET)
        other = syscall(438, task, fd, 0)
        try:
            assert not os.get_inheritable(other)
            assert os.read(other, 3) == b'one'
            assert os.read(fd, 4) == b'-two'
        finally:
            os.close(other)
        syscall(438, task, 0x7ffffffe, 0, error=errno.EBADF)
        syscall(438, fd, fd, 0, error=errno.EBADF)
        syscall(438, task, fd, 1, error=errno.EINVAL)
        if guest:
            reader, writer = os.pipe()
            pid = os.fork()
            if pid == 0:
                os.close(writer)
                os.read(reader, 1)
                os._exit(0)
            os.close(reader)
            child = os.pidfd_open(pid)
            try:
                syscall(438, child, fd, 0, error=errno.EPERM)
            finally:
                os.close(writer)
                assert os.waitpid(pid, 0) == (pid, 0)
            syscall(438, child, fd, 0, error=errno.ESRCH)
            os.close(child)
    finally:
        os.close(fd)
        os.close(task)


nodes()
file_context()
pidfd_self()
timer()
copy_ranges()
sync_ranges()
pipes()
if guest or sys.argv[1:] == ["linux"]:
    description_queries()
    owner_queries()
if guest:
    import concurrent.futures
    mount_context_errors()
    credentials()
    with concurrent.futures.ThreadPoolExecutor(1) as executor:
        executor.submit(credentials).result()
