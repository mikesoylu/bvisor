"""Rotate level-triggered epoll results without consuming any source."""
import ctypes as c
import errno
import fcntl
import time
import mmap
import os
import select
import socket
import struct
import threading

libc = c.CDLL(None, use_errno=True)
IN = select.EPOLLIN
calls = (232, 281, 441)
record = struct.Struct("=IQ")


def watch(ep, target, key, op=1):
    event = record.pack(IN, key)
    assert libc.epoll_ctl(ep, op, target, event) == 0, c.get_errno()


def wait(ep, n, nr=232, address=None, expected=None):
    timeout = (c.c_long * 2)()
    buf = (c.c_ubyte * (n * record.size))()
    ptr = c.c_void_p(address or c.addressof(buf))
    count = libc.syscall(nr, ep, ptr, n, timeout if nr == 441 else 0, c.c_void_p(), c.c_size_t(8))
    if expected is not None:
        assert count == -1 and c.get_errno() == expected, (nr, count, c.get_errno())
        return []
    assert 0 <= count <= n, (nr, count, c.get_errno())
    return list(record.iter_unpack(c.string_at(ptr, count * record.size)))


def cycle(first, second, keys):
    a, b = [], []
    for i in range(len(keys) * 2):
        for rows, aliases in ((a, first), (b, second)):
            result = wait(aliases[i % len(aliases)], 1, calls[i % len(calls)])
            assert len(result) == 1, result
            rows.extend(result)
    for seen in (a, b):
        batch = seen[:len(keys)]
        assert sorted(batch) == sorted(keys) and seen[len(keys):] == batch, seen


def check_boundaries(ep, keys):
    # Two complete records followed by the mask of a third. A failed
    # third data word must not consume a turn, even across syscall forms.
    page = mmap.PAGESIZE
    with mmap.mmap(-1, 2 * page, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS) as region:
        end = c.addressof(c.c_char.from_buffer(region)) + page
        assert libc.mprotect(c.c_void_p(end), page, 0) == 0
        for nr in calls:
            batch = wait(ep, len(keys), nr, end - 28)
            assert len(batch) == 2, (nr, batch)
            wait(ep, 1, nr, end, errno.EFAULT)
            batch += wait(ep, len(keys) - 2)
            assert sorted(batch) == sorted(keys), (nr, batch, keys)


def reused_number(peer):
    # The same numeric tfd can name several different live watches.
    # Keep the TCP prefix below SO_RCVLOWAT at every step.
    with select.epoll() as group:
        ep = group.fileno()
        slot = os.dup(peer)
        watch(ep, slot, 0xcafe)
        os.close(slot)
        assert not wait(ep, 4)
        path = os.open("/tmp", os.O_PATH)
        if path != slot:
            os.dup2(path, slot)
            os.close(path)
        assert not wait(ep, 4)
        held = []
        try:
            for key in (22, 33, 44):
                src = os.eventfd(1, os.EFD_NONBLOCK)
                os.dup2(src, slot)
                os.close(src)
                watch(ep, slot, key)
                held.append(fcntl.fcntl(slot, fcntl.F_DUPFD_CLOEXEC, 520))
            # Two slots are stale, one still names the installed event.
            keys = [(IN, key) for key in (22, 33, 44)]
            batch = [event for nr in calls for event in wait(ep, 1, nr)]
            assert sorted(batch) == keys, batch
            os.dup2(peer, slot)
            assert sorted(wait(ep, 4)) == keys
            for alias in held:
                assert os.eventfd_read(alias) == 1
            assert not wait(ep, 4)
            # Park with only the original TCP prefix queued. Keep an
            # event alive across moving its last alias during the wait.
            def trigger():
                time.sleep(.03)
                newer = os.dup(held[0])
                os.close(held[0])
                held[0] = newer
                os.eventfd_write(newer, 1)
            writer = threading.Thread(target=trigger)
            writer.start()
            try:
                records = (c.c_ubyte * 48)()
                n = libc.syscall(232, ep, records, 4, 1500)
                assert n == 1 and record.unpack_from(records) == (IN, 22), (n, bytes(records))
            finally:
                writer.join()
            assert os.eventfd_read(held[0]) == 1
            assert not wait(ep, 4)
        finally:
            os.close(slot)
            for alias in held:
                os.close(alias)


def exercise(peer):
    # Both epoll objects have identical registrations and opaque data.
    # Alternating their aliases must still give each an independent turn.
    counters = [os.eventfd(1, os.EFD_NONBLOCK) for _ in range(4)]
    keys = [(IN, value) for value in (0, 2**64-1, 0x8123456789abcdef, 23)]
    with select.epoll() as a, select.epoll() as b:
        first = a.fileno(), os.dup(a.fileno())
        second = b.fileno(), os.dup(b.fileno())
        try:
            for ep in (first[0], second[0]):
                watch(ep, peer, 400)
                for fd, (_, key) in zip(counters, keys):
                    watch(ep, fd, key)
            cycle(first, second, keys)
            check_boundaries(first[0], keys)
            assert os.eventfd_read(counters[0]) == 1
            keys[1] = (IN, 88)
            for ep in (first[0], second[0]):
                watch(ep, counters[1], 88, 3)
            cycle(first, second, keys[1:])
            # A different thread using the same table must see fresh
            # readiness and the next entry in the same rotation.
            seen = []
            for i in range(3):
                def read_one():
                    seen.extend(wait(first[i % 2], 1))
                if i == 1:
                    worker = threading.Thread(target=read_one)
                    worker.start()
                    worker.join()
                else:
                    read_one()
            assert sorted(seen) == sorted(keys[1:]), seen
            for fd in counters[1:]:
                assert os.eventfd_read(fd) == 1
            assert wait(first[0], 1) == wait(second[0], 4) == []
        finally:
            for fd in [first[1], second[1], *counters]:
                os.close(fd)


for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
    with socket.socket(family) as listener, socket.socket(family) as client:
        listener.bind((host, 0))
        listener.listen()
        client.connect(listener.getsockname())
        with listener.accept()[0] as peer:
            peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVLOWAT, 4)
            client.sendall(b"ab")
            assert peer.recv(2, socket.MSG_PEEK) == b"ab"
            exercise(peer.fileno())
            reused_number(peer.fileno())
            client.sendall(b"cd")
            assert peer.recv(4) == b"abcd"
print("epoll rotation passed")
