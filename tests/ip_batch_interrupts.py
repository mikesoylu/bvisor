"""Interrupt a multi-message IP send after a blocked first entry or during a drain."""
import ctypes as c
import os
import select
import signal
import socket
import time

lib = c.CDLL(None, use_errno=True)
lib.syscall.restype = c.c_long
sentinel = 0x12345678abcdef01
flags = socket.MSG_NOSIGNAL
now = flags | socket.MSG_DONTWAIT


def batch(tx, rx, count, delay):
    payload = c.create_string_buffer(bytes(range(count)))
    vectors = (c.c_ulong * (2*count))()
    headers = (c.c_ulong * (8*count))()
    for i in range(count):
        vectors[2*i] = c.addressof(payload) + i
        vectors[2*i+1] = 0 if tx.type == socket.SOCK_DGRAM and i % 5 == 0 else 1
        headers[8*i+2] = c.addressof(vectors) + 16*i
        headers[8*i+3] = 1
        headers[8*i+7] = sentinel
    if delay:
        filled = 0
        for _ in range(64):
            try:
                filled += tx.send(b"f"*32768, now)
            except BlockingIOError:
                break
        else:
            raise AssertionError("could not fill send queue")
        assert filled > 0
        child = os.fork()
        if not child:
            time.sleep(.023)
            assert rx.recv(filled, socket.MSG_WAITALL) == b"f"*filled
            os._exit(0)
    try:
        signal.setitimer(signal.ITIMER_REAL, .003 if delay else .0005, .0017)
        n = lib.syscall(307, tx.fileno(), headers, c.c_ulong(2**32+count), flags)
        err = c.get_errno()
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        if delay:
            assert os.waitpid(child, 0) == (child, 0)
    assert 0 < n <= count, (n, err)
    for i in range(count):
        length = vectors[2*i+1]
        expected = (sentinel & ~0xffffffff) | length if i < n else sentinel
        assert headers[8*i+7] == expected, (i, n, hex(headers[8*i+7]))
        if i < n:
            assert select.select([rx], [], [], 1)[0]
            assert rx.recv(1) == payload.raw[i:i+length]
    # No extra entry may have been sent before restarting the caller.
    assert not select.select([rx], [], [], .012)[0], (n, rx.recv(128, socket.MSG_PEEK | now))


signal.signal(signal.SIGALRM, lambda *_: None)
signal.siginterrupt(signal.SIGALRM, False)
with socket.socket() as listener, socket.socket() as tx:
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    tx.connect(listener.getsockname())
    tx.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
    with listener.accept()[0] as rx, tx.dup() as alias:
        for _ in range(3):
            batch(tx, rx, 3, True)
            batch(alias, rx, 2, True)
with socket.socket(type=socket.SOCK_DGRAM) as tx, socket.socket(type=socket.SOCK_DGRAM) as rx:
    rx.bind(("127.0.0.1", 0))
    tx.connect(rx.getsockname())
    for _ in range(4):
        batch(tx, rx, 64, False)
print("batch delivery passed")
