"""File-table ownership, lock lifetimes and atomic replacement in an application."""
import ctypes as c
import errno
import fcntl
import os
import sys
import threading

syscall = c.CDLL(None, use_errno=True).syscall
path = "/tmp/ownership"
other = "/tmp/other"
with open(path, "wb") as stream:
    stream.write(b"abcdef")
with open(other, "wb") as stream:
    stream.write(b"replacement")


def acquire():
    fd = os.open(path, os.O_RDWR)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return fd


def unlocked():
    os.close(acquire())


def assert_locked():
    with open(path, "rb") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        raise AssertionError("open description was released early")


fd = acquire()
alias = os.dup(fd)
assert os.lseek(fd, 3, 0) == 3
assert os.lseek(alias, 0, 1) == 3
assert os.read(alias, 1) == b"d"
assert os.lseek(fd, 0, 1) == 4
assert os.fstat(fd) == os.fstat(alias)
os.close(fd)
assert_locked()
os.close(alias)
unlocked()

# The lock must disappear on the final close, including close_range
# and replacement of an entry by an unrelated open description.
for n in range(12):
    fd = acquire()
    assert os.lseek(fd, n % 6, 0) == n % 6
    if n % 3 == 0:
        assert syscall(436, fd, fd, 0) == 0, c.get_errno()
    else:
        second = os.open(other, os.O_RDONLY)
        if n % 3 == 2:
            high = fcntl.fcntl(second, fcntl.F_DUPFD, 517)
            os.close(second)
            second = high
        assert os.dup2(second, fd) == fd
        assert os.fstat(fd).st_size == 11 and os.lseek(fd, 0, 1) == 0
        os.close(second)
        os.close(fd)
    unlocked()
    with open(path, "rb") as stream:
        assert os.lseek(stream.fileno(), 0, 1) == 0
        assert os.fstat(stream.fileno()).st_size == 6

fd = acquire()
os.set_inheritable(fd, True)
assert syscall(436, fd, fd, 4) == 0 and not os.get_inheritable(fd)
assert syscall(436, fd + 1, fd, 2) == -1 and c.get_errno() == errno.EINVAL
assert_locked()
pid = os.fork()
if pid == 0:
    assert os.lseek(fd, 2, 0) == 2
    assert os.read(fd, 2) == b"cd"
    os.close(fd)
    os._exit(0)
assert os.waitpid(pid, 0) == (pid, 0)
assert os.lseek(fd, 0, 1) == 4
assert_locked()
os.close(fd)
unlocked()


def replace(shared, operation):
    if operation == "unshare":
        assert syscall(272, 0x400) == 0, c.get_errno()
    elif operation == "range":
        assert syscall(436, shared, shared, 2) == 0, c.get_errno()
    with open(other, "rb") as source:
        if source.fileno() != shared:
            os.dup2(source.fileno(), shared)
        assert os.lseek(shared, 0, 1) == 0
        assert os.fstat(shared).st_size == 11
        if source.fileno() != shared:
            os.close(shared)
    completed.append(operation)


for action in ("unshare", "range", "shared"):
    fd = acquire()
    assert os.lseek(fd, 2, 0) == 2
    completed = []
    worker = threading.Thread(target=replace, args=(fd, action))
    worker.start()
    worker.join()
    assert completed == [action]
    if action != "shared":
        assert os.lseek(fd, 0, 1) == 2 and os.fstat(fd).st_size == 6
        assert_locked()
        os.close(fd)
    else:
        assert syscall(8, fd, 0, 1) == -1 and c.get_errno() == errno.EBADF
    unlocked()

# Two F_DUPFD searches must allocate different slots with a common
# offset. A nonleader exec takes the leader's TID and only the aliases
# marked inheritable. Require both previously free numbers to remain
# available after CLOEXEC even when the survivor has a lower number.
fd = acquire()
assert os.lseek(fd, 2, 0) == 2
keep = fcntl.fcntl(fd, fcntl.F_DUPFD, 80)
drop = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 80)
assert (keep, drop) == (80, 81)
assert os.dup2(keep, 82) == 82
assert os.dup2(drop, 83, inheritable=False) == 83
assert os.lseek(83, 0, 1) == 2
os.close(fd)
pid = os.fork()
if pid == 0:
    def inherit():
        assert syscall(272, 0x400) == 0, c.get_errno()
        os.execv(sys.executable, [sys.executable, "-ISB", "-c", """
import errno, os
for fd in (81, 83):
    try:
        os.fstat(fd)
    except OSError as e:
        assert e.errno == errno.EBADF
    else:
        raise AssertionError(fd)
assert os.fstat(80) == os.fstat(82)
assert os.read(80, 2) == b'cd'
assert os.lseek(82, 0, 1) == 4
os.close(80)
os.close(82)
"""])
    worker = threading.Thread(target=inherit)
    worker.start()
    worker.join()
    os._exit(10)
assert os.waitpid(pid, 0) == (pid, 0)
assert os.lseek(keep, 0, 1) == 4
for slot in (80, 81, 82):
    os.close(slot)
assert_locked()
os.close(83)
unlocked()

# Closing the last CLOEXEC alias must also release its advisory lock.
fd = acquire()
assert not os.get_inheritable(fd)
os.execv(sys.executable, [sys.executable, "-ISB", "-c", """
import fcntl
with open('/tmp/ownership', 'r+b') as stream:
    fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
    print('file table passed')
"""])
