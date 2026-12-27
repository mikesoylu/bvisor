"""Copied Unix datagram sends can wait only while the peer is stable."""
import os
import socket
import struct
import threading
import time

NOW = socket.MSG_DONTWAIT
LEVEL = socket.SOL_SOCKET
FILL = b'f' * 1024


def full(a):
    a.setsockopt(LEVEL, socket.SO_SNDBUF, 4096)
    a.setsockopt(LEVEL, socket.SO_SNDTIMEO, struct.pack("ll", 2, 0))
    a.setblocking(False)
    for count in range(512):
        try:
            assert os.write(a.fileno(), FILL) == len(FILL)
        except BlockingIOError:
            assert count
            return count
    raise AssertionError("queue still writable")


def blocked(a, flags=0, controls=()):
    try:
        a.sendmsg([b'not sent'], controls, flags)
    except BlockingIOError:
        return
    raise AssertionError("sent on a full queue")


def pending(a, payload):
    began = threading.Event()
    results = []

    def send():
        began.set()
        try:
            results.append(a.sendmsg([payload]))
        except BlockingIOError:
            results.append("blocked")

    worker = threading.Thread(target=send)
    worker.start()
    assert began.wait(1)
    worker.join(.05)
    assert worker.is_alive(), results
    return worker, results


def drain(b, count):
    for _ in range(count):
        assert b.recv(2048, NOW) == FILL


def empty(b):
    try:
        b.recv(32, NOW)
    except BlockingIOError:
        return
    raise AssertionError("unexpected or duplicate datagram")


# A connect completed in the Blood IP stack never changes a Unix peer.
with socket.socket(type=socket.SOCK_DGRAM) as ip:
    ip.connect(('127.0.0.1', 14445))

a, b = socket.socketpair(type=socket.SOCK_DGRAM)
with a, b:
    count = full(a)
    blocked(a)  # O_NONBLOCK
    a.setblocking(True)
    blocked(a, NOW)
    a.setsockopt(LEVEL, socket.SO_SNDTIMEO, struct.pack("ll", 0, 80000))
    start = time.monotonic()
    blocked(a)
    assert time.monotonic() - start >= .04
    drain(b, count)
    empty(b)

for payload in (b'one record', b''):
    a, b = socket.socketpair(type=socket.SOCK_DGRAM)
    with a, b:
        count = full(a)
        a.setblocking(True)
        worker, results = pending(a, payload)
        drain(b, count)
        worker.join(3)
        assert results == [len(payload)], results
        assert b.recv(32, NOW) == payload
        empty(b)

# A connect through an alias must cancel the old request before retry,
# even after the peer drains its queue.
a, b = socket.socketpair(type=socket.SOCK_DGRAM)
with a, b, a.dup() as alias, socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as other:
    other.bind(b'\0pair-replacement')
    count = full(a)
    a.setblocking(True)
    worker, results = pending(a, b'old peer')
    alias.connect(other.getsockname())
    drain(b, count)
    worker.join(3)
    assert results == ["blocked"], results
    empty(other)
    assert a.sendmsg([b'new peer']) == 8
    assert other.recv(32, NOW) == b'new peer'
    empty(other)

print('Unix datagram waits passed')
