"""POSIX message queue waits and aliases inside a disposable guest."""
import ctypes as c
import errno
import fcntl
import os
import resource
import signal
import stat
import time


lib = c.CDLL(None, use_errno=True)
Attr = c.c_long * 8
Stamp = c.c_long * 2
name = b"/bvisor-posix-waits"
create = os.O_CREAT | os.O_EXCL | os.O_RDWR
limits = resource.getrlimit(resource.RLIMIT_MSGQUEUE)
resource.setrlimit(resource.RLIMIT_MSGQUEUE, (0, limits[1]))
assert lib.mq_open(name, create, 0o600, Attr(0, 1, 128)) == -1 and c.get_errno() == errno.EMFILE
resource.setrlimit(resource.RLIMIT_MSGQUEUE, limits)
mask = os.umask(0o027)
queue = lib.mq_open(name, create, 0o666, Attr(0, 1, 128))
assert queue >= 0, c.get_errno()
assert stat.S_IMODE(os.fstat(queue).st_mode) == 0o640
alias = os.dup(queue)
other = lib.mq_open(name, os.O_RDONLY | os.O_NONBLOCK)
assert other >= 0 and lib.mq_unlink(name) == 0
os.umask(0)
replacement = lib.mq_open(name, create, 0o666, Attr(0, 1, 128))
os.umask(mask)
assert replacement >= 0 and stat.S_IMODE(os.fstat(replacement).st_mode) == 0o666
assert lib.mq_unlink(name) == 0
buf = c.create_string_buffer(128)
priority = c.c_uint()


def receive(value, rank):
    n = lib.mq_receive(queue, buf, 128, c.byref(priority))
    assert n == len(value) and buf.raw[:n] == value and priority.value == rank, (n, c.get_errno())


def expect(code, call, *args):
    c.set_errno(0)
    assert call(*args) == -1 and c.get_errno() == code, (call.__name__, c.get_errno(), code)


def delayed(op):
    pid = os.fork()
    if pid == 0:
        time.sleep(0.04)
        op()
        os._exit(0)
    return pid


# mq_open takes a single raw name. An empty name is absent, while
# separators are forbidden. TRUNC has no effect on an existing message.
for op in (240, 241):
    expect(errno.ENOENT, lib.syscall, op, b"", os.O_RDONLY, 0, None)
    expect(errno.EACCES, lib.syscall, op, b"a/b", os.O_RDONLY, 0, None)
flags = os.O_RDWR | os.O_NONBLOCK | os.O_APPEND | os.O_NOFOLLOW
first = lib.mq_open(name, create | os.O_NONBLOCK, 0o600, Attr(0, 1, 128))
assert first >= 0 and lib.mq_send(first, b"keep", 4, 99) == 0
again = lib.mq_open(name, flags | os.O_TRUNC)
assert again >= 0 and lib.mq_unlink(name) == 0
assert lib.mq_receive(again, buf, 128, c.byref(priority)) == 4
assert buf.raw[:4] == b"keep" and priority.value == 99
os.close(first)
os.close(again)

# mq_open always sets the slot's close-on-exec bit. Passing O_CLOEXEC
# explicitly also leaves that flag in the shared open description.
qfd = lib.mq_open(name, create | os.O_CLOEXEC, 0o600, Attr(0, 1, 128))
assert qfd >= 0 and lib.mq_unlink(name) == 0
qalias = lib.syscall(32, qfd)
assert qalias >= 0
assert fcntl.fcntl(qfd, fcntl.F_GETFD) == 1
assert fcntl.fcntl(qalias, fcntl.F_GETFD) == 0
assert fcntl.fcntl(qfd, fcntl.F_SETFD, 0) == 0
assert fcntl.fcntl(qfd, fcntl.F_GETFD) == 0
assert fcntl.fcntl(qalias, fcntl.F_SETFD, 1) == 0
assert fcntl.fcntl(qalias, fcntl.F_GETFD) == 1
assert fcntl.fcntl(qfd, fcntl.F_GETFL) == os.O_CLOEXEC | os.O_RDWR
os.close(qalias)
os.close(qfd)


def send(value):
    assert lib.mq_send(alias, value, len(value), 11) == 0, c.get_errno()


def send_and_exit():
    # The replacement has the original name but a different queue ID.
    # The parent's waiting receive can only match the original object.
    assert lib.mq_send(replacement, b"other", 5, 13) == 0
    send(b"first")


try:
    original = Attr()
    assert lib.mq_setattr(alias, Attr(os.O_NONBLOCK), original) == 0
    assert list(original[:4]) == [0, 1, 128, 0]
    expect(errno.EAGAIN, lib.mq_receive, queue, buf, 128, None)
    assert lib.mq_setattr(queue, Attr(), original) == 0
    assert original[0] == os.O_NONBLOCK
    expect(errno.EAGAIN, lib.mq_receive, other, buf, 128, None)
    expect(errno.EBADF, lib.mq_send, other, b"x", 1, 0)
    expect(errno.EINVAL, lib.mq_setattr, queue, Attr(1), None)
    expect(errno.EINVAL, lib.mq_send, queue, b"", 0, 32768)
    expect(errno.EMSGSIZE, lib.mq_send, queue, b"x" * 129, 129, 0)
    expect(errno.EMSGSIZE, lib.mq_receive, queue, buf, 127, None)
    expect(errno.EINVAL, lib.mq_timedreceive, queue, buf, 128, None, Stamp(0, 1000000000))

    # The receive and then the send must each sleep while another task
    # continues to use the queue through the same open description.
    for _ in range(3):
        # Exit immediately after delivery. SIGCHLD may arrive while the
        # supervisor is still returning from the child's mq_send.
        child = delayed(send_and_exit)
        receive(b"first", 11)
        assert os.waitpid(child, 0) == (child, 0)
        assert lib.mq_receive(replacement, buf, 128, c.byref(priority)) == 5
        assert buf.raw[:5] == b"other" and priority.value == 13
    send(b"second")
    child = delayed(lambda: receive(b"second", 11))
    send(b"")
    assert os.waitpid(child, 0) == (child, 0)
    expect(errno.ETIMEDOUT, lib.mq_timedsend, queue, b"extra", 5, 0, Stamp(0, 0))
    receive(b"", 11)
    start = time.time_ns()
    end = Stamp(*divmod(start + 30_000_000, 1_000_000_000))
    expect(errno.ETIMEDOUT, lib.mq_timedreceive, queue, buf, 128, None, end)
    assert time.time_ns() >= start + 30_000_000

    signal.signal(signal.SIGALRM, lambda *_: None)
    # Under CPU contention an alarm can arrive before entering the
    # receive. Repeat until the blocked call actually sees the signal
    # and use an absolute deadline to bound failures.
    end = Stamp(*divmod(time.time_ns() + 3_000_000_000, 1_000_000_000))
    signal.setitimer(signal.ITIMER_REAL, .04, .04)
    try:
        expect(errno.EINTR, lib.mq_timedreceive, queue, buf, 128, None, end)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    send(b"uninterrupted")
    receive(b"uninterrupted", 11)
finally:
    for fd in (alias, other, queue, replacement):
        os.close(fd)
print("POSIX queues passed")
