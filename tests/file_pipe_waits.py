"""Blocking anonymous pipes, vector copyout, interruption and EOF."""
import ctypes as c
import errno
import os
import resource
import signal
import time

lib = c.CDLL(None, use_errno=True)
seen = []
signal.signal(signal.SIGALRM, lambda n, frame: seen.append(n))
buf = c.create_string_buffer(8)
vec = (c.c_ulong * 6)(c.addressof(buf) + 6, 2, 0, 0, c.addressof(buf), 6)


def read(fd, scatter):
    if scatter:
        n = lib.readv(fd, vec, 3)
        return n, c.get_errno(), buf.raw[6:] + buf.raw[:6]
    n = lib.read(fd, buf, 8)
    return n, c.get_errno(), buf.raw


for scatter in (False, True):
    for packet in (0, os.O_DIRECT):
        rd, wr = os.pipe2(packet)
        alias = os.dup2(rd, 733 if resource.getrlimit(resource.RLIMIT_NOFILE)[0] >= 1024 else 37)
        for fd in (rd, alias):
            seen.clear()
            signal.siginterrupt(signal.SIGALRM, True)
            signal.setitimer(signal.ITIMER_REAL, .04)
            buf.raw = b"." * 8
            n, code, data = read(fd, scatter)
            assert seen == [signal.SIGALRM] and (n, code, data) == (-1, errno.EINTR, b"." * 8), (fd, n, code, data)
        child = os.fork()
        if not child:
            os.close(rd)
            os.close(alias)
            time.sleep(.13)
            os.stat("/")
            assert os.write(wr, b"abcdefghij") == 10
            time.sleep(.10)
            os.close(wr)
            os._exit(0)
        os.close(wr)
        seen.clear()
        signal.siginterrupt(signal.SIGALRM, False)
        signal.setitimer(signal.ITIMER_REAL, .04)
        n, code, data = read(alias, scatter)
        assert seen == [signal.SIGALRM] and (n, data) == (8, b"abcdefgh"), (n, code, data, seen)
        if not packet:
            assert os.read(rd, 2) == b"ij"
        assert read(rd, scatter)[0] == 0
        assert os.waitpid(child, 0) == (child, 0)
        os.close(rd)
        os.close(alias)

# A signal and a ready descriptor can reach the supervisor together.
# A restarted read must neither lose the worker's result nor replay it.
for restart in (False, True):
    rd, wr = os.pipe()
    seen.clear()
    signal.signal(signal.SIGUSR1, lambda n, frame: seen.append(n))
    signal.siginterrupt(signal.SIGUSR1, not restart)
    parent = os.getpid()
    expected = bytes(range(128))
    child = os.fork()
    if not child:
        os.close(rd)
        for i in expected:
            if i % 2:
                os.kill(parent, signal.SIGUSR1)
            assert os.write(wr, bytes([i])) == 1
            if not i % 2:
                os.kill(parent, signal.SIGUSR1)
            time.sleep(.0005)
        os._exit(0)
    os.close(wr)
    got = bytearray()
    while True:
        n, code, data = read(rd, len(got) % 2)
        if n < 0:
            assert code == errno.EINTR, code
            continue
        if not n:
            break
        got.extend(data[:n])
    assert os.waitpid(child, 0) == (child, 0)
    assert seen and got == expected, (len(seen), got)
    os.close(rd)

print("pipe waits passed")
