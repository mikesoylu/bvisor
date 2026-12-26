"""Exercise queues, semaphores and memory in this test's private IPC namespace."""
import ctypes as C
import errno
import os
import signal
import struct
import time


lib = C.CDLL(None, use_errno=True)
lib.msgrcv.argtypes = [C.c_int, C.c_void_p, C.c_size_t, C.c_long, C.c_int]
NOWAIT, NOERROR, EXCEPT, COPY = 2048, 4096, 8192, 16384
KEY = 714907
queue = lib.msgget(KEY, 0o3600)
assert queue >= 0


def expect_error(code, operation, *args):
    result = operation(*args)
    assert result == -1 and C.get_errno() == code, (result, C.get_errno(), code)


def send(kind, payload, flags=0):
    return lib.msgsnd(queue, struct.pack("=q", kind) + payload, len(payload), flags)


def receive(selector=0, size=64, flags=0):
    buf = C.create_string_buffer(8 + size)
    n = lib.msgrcv(queue, buf, size, selector, flags)
    if n < 0:
        return -1
    return struct.unpack_from("=q", buf.raw)[0], buf.raw[8:8 + n]


def delayed(action):
    pid = os.fork()
    if pid == 0:
        time.sleep(.06)
        os._exit(0 if action() else 1)
    return pid


def reap(pid):
    assert os.waitpid(pid, 0)[1] == 0


try:
    assert lib.msgget(KEY, 0) == queue
    expect_error(errno.EEXIST, lib.msgget, KEY, 0o3600)
    expect_error(errno.EINVAL, lib.syscall, 71, queue, 256, None)
    assert lib.msgget(KEY, 0) == queue
    expect_error(errno.ENOMSG, receive, 0, 1, NOWAIT)
    expect_error(errno.ENOMSG, lib.msgrcv, queue, None, 0, 0, COPY | NOWAIT)
    expect_error(errno.EFAULT, lib.msgrcv, queue, None, 8, 0, COPY | NOWAIT)
    expect_error(errno.EINVAL, lib.msgrcv, queue, None, 8, 0, COPY | NOWAIT | EXCEPT)
    assert send(1, b"data") == 0
    expect_error(errno.EFAULT, lib.msgrcv, queue, None, 8, 0, COPY | NOWAIT)
    meta = C.create_string_buffer(120)
    assert lib.msgctl(queue, 2, meta) == 0
    assert struct.unpack_from("=QQ", meta.raw, 72) == (4, 1)
    assert struct.unpack_from("=I", meta.raw, 100)[0] == 0
    child = os.fork()
    if not child:
        failed = lib.msgrcv(queue, None, 8, 0, NOWAIT) == -1 and C.get_errno() == errno.EFAULT
        os._exit(0 if failed else 1)
    reap(child)
    assert lib.msgctl(queue, 2, meta) == 0
    assert struct.unpack_from("=QQ", meta.raw, 72) == (0, 0)
    assert struct.unpack_from("=I", meta.raw, 100)[0] == child
    assert struct.unpack_from("=Q", meta.raw, 56)[0] > 0
    expect_error(errno.EINVAL, send, 0, b"")
    assert send(3, b"first") == send(2, b"second") == send(2, b"third") == 0
    expect_error(errno.E2BIG, receive, 0, 1, NOWAIT)
    expect_error(errno.E2BIG, receive, 1, 2, COPY | NOWAIT)
    expect_error(errno.EINVAL, receive, 1, 2, COPY | NOERROR | NOWAIT)
    assert receive(1, 6, COPY | NOERROR | NOWAIT) == (2, b"second")
    assert receive(1, 64, COPY | NOWAIT) == (2, b"second")
    assert receive(-3) == (2, b"second")
    assert receive(3, 64, EXCEPT) == (2, b"third")
    assert receive(0, 2, NOERROR) == (3, b"fi")
    assert lib.msgctl(queue, 2, meta) == 0
    assert struct.unpack_from("=QQQ", meta.raw, 72) == (0, 0, 16384)
    struct.pack_into("=Q", meta, 88, 4)
    assert lib.msgctl(queue, 1, meta) == 0
    assert send(1, b"full") == 0
    expect_error(errno.EAGAIN, send, 1, b"x", NOWAIT)
    pid = delayed(lambda: receive() == (1, b"full"))
    assert send(5, b"next") == 0
    reap(pid)
    assert receive() == (5, b"next")
    pid = delayed(lambda: send(8, b"wake") == 0)
    assert receive(8) == (8, b"wake")
    reap(pid)
    signal.signal(signal.SIGALRM, lambda *_: None)
    signal.setitimer(signal.ITIMER_REAL, .06)
    expect_error(errno.EINTR, receive)
    assert send(1, b"") == 0
    assert receive() == (1, b"")
    pid = delayed(lambda: lib.msgctl(queue, 0, 0) == 0)
    expect_error(errno.EIDRM, receive)
    reap(pid)
    expect_error(errno.EINVAL, send, 1, b"")
    print("queue semantics passed")
finally:
    lib.msgctl(queue, 0, 0)

semid = lib.semget(KEY, 2, 0o3600)
assert semid >= 0


def semop(*ops, timeout=None):
    buf = b"".join(struct.pack("=HhH", *op) for op in ops)
    if timeout is None:
        return lib.semop(semid, buf, len(ops))
    ts = struct.pack("=qq", 0, timeout)
    return lib.semtimedop(semid, buf, len(ops), ts)


def values():
    result = C.create_string_buffer(4)
    assert lib.semctl(semid, 0, 13, result) == 0
    return struct.unpack("=HH", result.raw)


try:
    assert lib.semget(KEY, 0, 0) == semid
    expect_error(errno.EEXIST, lib.semget, KEY, 2, 0o3600)
    expect_error(errno.EACCES, lib.semget, KEY, 2, 0o777)
    expect_error(errno.EINVAL, lib.semget, KEY, 3, 0o777)
    expect_error(errno.EEXIST, lib.semget, KEY, 3, 0o3777)
    expect_error(errno.EINVAL, lib.syscall, 66, semid, 0, 256 | 16, 9)
    assert lib.semctl(semid, 0, 12) == 0
    expect_error(errno.EINVAL, lib.syscall, 66, semid, 0, 256, 0)
    assert lib.semget(KEY, 0, 0) == semid
    assert lib.semctl(semid, 0, 17, struct.pack("=HH", 1, 0)) == 0
    assert values() == (1, 0)
    expect_error(errno.EAGAIN, semop, (0, -1, 0), (1, -1, NOWAIT))
    assert values() == (1, 0)
    expect_error(errno.ERANGE, semop, (0, 32767, 0))
    expect_error(errno.EFBIG, semop, (2, 1, 0))
    assert semop((1, -1, 0), timeout=30000000) == -1 and C.get_errno() == errno.EAGAIN
    pid = delayed(lambda: lib.semctl(semid, 1, 14) == 1 and semop((1, 2, 0)) == 0)
    assert semop((0, -1, 0), (1, -1, 0), timeout=900000000) == 0
    reap(pid)
    assert values() == (0, 1)
    pid = delayed(lambda: lib.semctl(semid, 1, 15) == 1 and lib.semctl(semid, 1, 16, 0) == 0)
    assert semop((1, 0, 0), timeout=900000000) == 0
    reap(pid)
    pid = os.fork()
    if pid == 0:
        assert semop((0, 3, 4096)) == 0
        assert values() == (3, 0)
        os._exit(0)
    reap(pid)
    assert values() == (0, 0)
    # A normal batch must preserve the owner's existing SEM_UNDO
    # journal. Exit alone must then wake the process waiting for zero.
    ready, writer = os.pipe()
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGCHLD])
    pid = os.fork()
    if pid == 0:
        os.close(ready)
        ok = semop((0, 4, 4096), (1, 3, 4096)) == 0 and semop((0, -1, 0), (1, 1, 0)) == 0
        os.write(writer, b"R" if ok else b"E")
        for _ in range(250):
            if lib.semctl(semid, 0, 15) == 1:
                os._exit(0)
            time.sleep(.002)
        os._exit(1)
    os.close(writer)
    try:
        assert os.read(ready, 1) == b"R" and values() == (3, 4)
        assert semop((0, 0, 0), timeout=900000000) == 0
        reap(pid)
        assert values() == (0, 1)
        assert lib.semctl(semid, 1, 11) == pid
        assert lib.semctl(semid, 1, 16, 0) == 0
    finally:
        os.close(ready)
        signal.pthread_sigmask(signal.SIG_SETMASK, previous)
    meta = C.create_string_buffer(104)
    assert lib.semctl(semid, 0, 2, meta) == 0
    assert struct.unpack_from("=Q", meta.raw, 80)[0] == 2
    pid = delayed(lambda: lib.semctl(semid, 0, 0) == 0)
    expect_error(errno.EIDRM, semop, (0, -1, 0))
    reap(pid)
    print("semaphore semantics passed")
finally:
    lib.semctl(semid, 0, 0)


# A key is a guest lookup handle. IPC_RMID hides it immediately while
# live attachments retain their data and an independent generation.
lib.shmat.restype = C.c_void_p
key = 553930
segment = lib.shmget(key, 4097, 0o3600)
assert segment >= 0, C.get_errno()
expect_error(errno.EEXIST, lib.shmget, key, 4097, 0o3600)
expect_error(errno.EINVAL, lib.shmget, key, 4098, 0o600)
assert lib.shmget(key, 0, 0) == segment
info = C.create_string_buffer(112)
assert lib.shmctl(segment, 2, info) == 0
assert struct.unpack_from("=IIIII", info.raw) == (key, os.geteuid(), os.getegid(), os.geteuid(), os.getegid())
assert struct.unpack_from("=Q", info.raw, 48) == (4097,)
assert struct.unpack_from("=I", info.raw, 80) == (os.getpid(),)
struct.pack_into("=I", info, 20, 0o400)
assert lib.shmctl(segment, 1, info) == 0
assert lib.shmat(segment, None, 0) == C.c_void_p(-1).value and C.get_errno() == errno.EACCES
struct.pack_into("=I", info, 20, 0o600)
assert lib.shmctl(segment, 1, info) == 0
base = lib.shmat(segment, None, 0)
assert base != C.c_void_p(-1).value
C.c_ubyte.from_address(base + 4096).value = 72
assert lib.shmctl(segment, 0, None) == 0
expect_error(errno.ENOENT, lib.shmget, key, 0, 0)
replacement = lib.shmget(key, 1, 0o3600)
assert replacement >= 0 and replacement != segment
assert lib.shmctl(segment, 2, info) == 0
assert struct.unpack_from("=I", info.raw)[0] == 0
assert struct.unpack_from("=Q", info.raw, 88)[0] == 1
assert C.c_ubyte.from_address(base + 4096).value == 72
assert lib.shmdt(C.c_void_p(base)) == 0
expect_error(errno.EINVAL, lib.shmctl, segment, 2, info)
assert lib.shmctl(replacement, 0, None) == 0
