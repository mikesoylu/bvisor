"""Blocking recvmmsg with a shared UDP peek offset, Linux amd64."""
import ctypes as c
import errno
import signal
import socket as s
import struct
import sys
import threading
import time

lib = c.CDLL(None, use_errno=True)
PEEK_OFF = 42
PEEK = s.MSG_PEEK
WAITFORONE = 0x10000
signal.alarm(12)


class Batch:
    def __init__(self):
        self.headers = c.create_string_buffer(64 * 3)
        self.iov = c.create_string_buffer(16 * 3)
        self.data = c.create_string_buffer(8 * 3)
        for i in range(3):
            struct.pack_into("QQ", self.iov, 16 * i, c.addressof(self.data) + 8 * i, 8)
            struct.pack_into("QQ", self.headers, 64 * i + 16, c.addressof(self.iov) + 16 * i, 1)
            struct.pack_into("I", self.headers, 64 * i + 56, 0xffffffff)

    def length(self, i):
        return struct.unpack_from("I", self.headers, 64 * i + 56)[0]

    def read(self, rx, flags):
        count = lib.recvmmsg(rx.fileno(), self.headers, 3, flags, None)
        if count < 0:
            return -c.get_errno()
        return [self.data.raw[8*i:8*i + self.length(i)] for i in range(count)]

    def wait(self, i):
        deadline = time.monotonic() + 1
        while self.length(i) == 0xffffffff:
            assert time.monotonic() < deadline
            time.sleep(.001)


def delayed(rx, tx, alias, flags):
    start, expected = (1, [3, 3, 5]) if flags else (7, [4, 4, 2])
    alias.setsockopt(1, PEEK_OFF, start)
    rx.setsockopt(1, s.SO_RCVTIMEO, struct.pack("ll", 2, 0))
    tx.send(b"abc")
    batch = Batch()
    seen = []

    def finish():
        for i, payload in enumerate((b"", b"de")):
            batch.wait(i)
            seen.append(alias.getsockopt(1, PEEK_OFF))
            tx.send(payload)

    sender = threading.Thread(target=finish)
    sender.start()
    result = batch.read(rx, flags)
    sender.join(3)
    assert result == [b"bc" if flags else b"abc", b"", b"de"], (flags, result, seen)
    assert seen + [rx.getsockopt(1, PEEK_OFF)] == expected, (flags, seen)
    if flags:
        assert [alias.recv(8) for _ in range(3)] == [b"abc", b"", b"de"]


def timeout(rx, tx, alias):
    for flags in (PEEK, PEEK | WAITFORONE):
        rx.setsockopt(1, PEEK_OFF, 1)
        rx.setsockopt(1, s.SO_RCVTIMEO, struct.pack("ll", 0, 30000))
        tx.send(b"abc")
        before = time.monotonic()
        assert Batch().read(rx, flags) == [b"bc"]
        if flags == PEEK:
            assert time.monotonic() - before >= .01
        assert alias.getsockopt(1, PEEK_OFF) == 3
        assert rx.recv(8) == b"abc"


def interrupted(rx, tx, alias):
    rx.setsockopt(1, s.SO_RCVTIMEO, struct.pack("ll", 2, 0))
    signal.signal(signal.SIGALRM, lambda *_: None)
    signal.siginterrupt(signal.SIGALRM, True)
    for flags in (PEEK, 0):
        alias.setsockopt(1, PEEK_OFF, 1)
        tx.send(b"xyz")
        tx.send(b"")
        batch = Batch()
        signal.setitimer(signal.ITIMER_REAL, .07)
        try:
            result = batch.read(rx, flags)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
        assert result == -errno.EINTR, result
        assert (batch.length(0), batch.length(1)) == ((2 if flags else 3), 0)
        assert alias.getsockopt(1, PEEK_OFF) == 1
        assert rx.recv(8, PEEK) == b"yz"
        assert rx.recv(8, PEEK) == b""
        assert [alias.recv(8) for _ in range(2)] == [b"xyz", b""]


def competing(rx, tx, alias):
    for reset in (False, True):
        alias.setsockopt(1, PEEK_OFF, 0)
        tx.send(b"abc")
        batch = Batch()
        result = []
        worker = threading.Thread(target=lambda: result.append(batch.read(rx, PEEK)))
        worker.start()
        batch.wait(0)
        if reset:
            alias.setsockopt(1, PEEK_OFF, 1)
        else:
            assert alias.recv(8) == b"abc"
        worker.join(1)
        assert result == [[b"abc"]], result
        if reset:
            assert rx.getsockopt(1, PEEK_OFF) == 1
            assert rx.recv(8) == b"abc"


for af, host in ((s.AF_INET, "127.0.0.1"), (s.AF_INET6, "::1")):
    with s.socket(af, s.SOCK_DGRAM) as rx, s.socket(af, s.SOCK_DGRAM) as tx, rx.dup() as alias:
        rx.bind((host, 0))
        tx.connect(rx.getsockname())
        delayed(rx, tx, alias, 0)
        delayed(rx, tx, alias, PEEK)
        timeout(rx, tx, alias)
        if "--receipts" in sys.argv:
            interrupted(rx, tx, alias)
            competing(rx, tx, alias)
print("UDP cursor waits passed")
