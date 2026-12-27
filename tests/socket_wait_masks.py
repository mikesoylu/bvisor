"""Mask-free libc waits, equivalent masks and atomic signal handoff."""
import ctypes as c
import errno
import os
import select
import signal
import socket
import struct
import threading
import time

lib = c.CDLL(None, use_errno=True)
IN = select.POLLIN
calls = (270, 271, 281, 441)


def wait(nr, source, ep, mask, ms=0, size=8):
    # Use full-width pointer and size values in the variadic ABI.
    ts = (c.c_long * 2)(ms // 1000, ms % 1000 * 1_000_000)
    item = c.c_uint64(source | (IN << 32))
    bits = (c.c_ulong * ((source + 64) // 64))()
    bits[source // 64] = 1 << (source % 64)
    event = (c.c_ubyte * 12)()
    c.set_errno(0)
    if nr == 270:
        packed = (c.c_ulong * 2)(mask, size)
        rc = lib.syscall(nr, source + 1, bits, None, None, ts, packed)
    elif nr == 271:
        rc = lib.syscall(nr, c.byref(item), 1, ts, c.c_void_p(mask), c.c_size_t(size))
    else:
        timeout = ts if nr == 441 else ms
        rc = lib.syscall(nr, ep, event, 1, timeout, c.c_void_p(mask), c.c_size_t(size))
    if rc < 0:
        return -c.get_errno()
    if nr == 270:
        assert sum(b.bit_count() for b in bits) == rc
        assert not rc or bits[source // 64] == 1 << (source % 64)
    elif nr == 271:
        assert item.value >> 48 == rc
    else:
        assert int.from_bytes(event[:4], 'little') == rc
    return rc


def exercise(peer, client, ep):
    fd = peer.fileno()
    ep.register(fd, IN)
    peer.setsockopt(1, socket.SO_RCVLOWAT, 4)
    peer.setsockopt(1, socket.SO_RCVTIMEO, struct.pack('ll', 1, 0))
    client.sendall(b'ab')
    assert peer.recvmsg(2, 0, socket.MSG_PEEK | socket.MSG_WAITALL)[0] == b'ab'

    current = (c.c_ulong * 16)()
    assert lib.sigprocmask(0, None, current) == 0
    assert current[0] & (1 << (signal.SIGUSR1 - 1))
    mask = c.addressof(current)
    same = c.c_ulong(current[0] | (1 << 8) | (1 << 18))

    # libc can pass a non-null sixth argument even for NULL sigmask.
    for sigset in (None, current):
        bits = (c.c_ulong * 16)()
        bits[fd // 64] = 1 << (fd % 64)
        zero = (c.c_long * 2)()
        assert lib.pselect(fd + 1, bits, None, None, zero, sigset) == 0
        assert not any(bits)
    for nr in calls:
        for pointer in (0, mask, c.addressof(same)):
            assert wait(nr, fd, ep.fileno(), pointer) == 0, (nr, pointer)
        for bad in (0, 7, 8 + (1 << 32)):
            result = wait(nr, fd, ep.fileno(), mask, size=bad)
            assert result == -errno.EINVAL, (nr, bad, result)
        assert wait(nr, fd, ep.fileno(), 1) == -errno.EFAULT
        start = time.monotonic()
        assert wait(nr, fd, ep.fileno(), mask, ms=18) == 0
        assert time.monotonic() - start >= .013

    for nr in calls:
        worker = threading.Timer(.025, client.sendall, args=(b'cd',))
        worker.start()
        try:
            assert wait(nr, fd, ep.fileno(), mask, ms=1200) == 1
        finally:
            worker.join()
        assert peer.recv(4) == b'abcd'
        if nr != calls[-1]:
            client.sendall(b'ab')
            assert peer.recvmsg(2, 0, socket.MSG_PEEK | socket.MSG_WAITALL)[0] == b'ab'

    # A mask that actually unblocks a pending signal must be installed
    # by the caller. No data is ready to win the race against EINTR.
    changed = c.c_ulong(current[0] & ~(1 << (signal.SIGUSR1 - 1)))
    for nr in calls:
        os.kill(os.getpid(), signal.SIGUSR1)
        assert signal.SIGUSR1 in signal.sigpending()
        seen.clear()
        result = wait(nr, fd, ep.fileno(), c.addressof(changed), ms=500)
        assert result == -errno.EINTR and seen == [signal.SIGUSR1], (nr, result, seen)
        assert signal.SIGUSR1 in signal.pthread_sigmask(signal.SIG_BLOCK, set())


seen = []
signal.signal(signal.SIGUSR1, lambda signo, frame: seen.append(signo))
original = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGUSR1})
try:
    for family, host in ((socket.AF_INET, '127.0.0.1'), (socket.AF_INET6, '::1')):
        with socket.socket(family) as listener, socket.socket(family) as client, select.epoll() as ep:
            listener.bind((host, 0))
            listener.listen()
            client.connect(listener.getsockname())
            with listener.accept()[0] as peer:
                exercise(peer, client, ep)
finally:
    signal.pthread_sigmask(signal.SIG_SETMASK, original)
print('socket wait masks passed')
