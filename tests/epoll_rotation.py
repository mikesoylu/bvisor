"""Rotate level-triggered epoll results without consuming any source."""
import ctypes as c
import errno
import fcntl
import time
import mmap
import os
import select
import signal
import socket
import struct
import sys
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


def blocking_edges():
    # The real epoll instance owns the edge, including across a timeout
    # of -1 and a NULL epoll_pwait2 timeout. A short prefix must not
    # cause the wait to return or consume a one-shot notification.
    def alarm(*args):
        raise TimeoutError("edge wait did not wake")

    signal.signal(signal.SIGALRM, alarm)
    for nr, mode in zip(calls, (select.EPOLLONESHOT, select.EPOLLET, select.EPOLLONESHOT | select.EPOLLET)):
        with socket.socket() as server, socket.socket() as client, select.epoll() as group:
            server.bind(("127.0.0.1", 0))
            server.listen()
            client.connect(server.getsockname())
            with server.accept()[0] as peer:
                peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVLOWAT, 4)
                group.register(peer, IN | mode)
                client.sendall(b"ab")
                ready = threading.Event()

                def send():
                    time.sleep(.04)
                    ready.set()
                    client.sendall(b"cd")

                t = threading.Thread(target=send)
                t.start()
                signal.alarm(3)
                try:
                    buf = (c.c_ubyte * 12)()
                    delay = c.c_void_p() if nr == 441 else c.c_long(-1)
                    n = libc.syscall(nr, group.fileno(), buf, 1, delay, c.c_void_p(), c.c_size_t(8))
                    assert n == 1 and ready.is_set(), (nr, mode, n, c.get_errno())
                    assert record.unpack(buf)[0] == IN
                    assert not group.poll(0, 1)
                    assert peer.recv(4) == b"abcd"
                finally:
                    signal.alarm(0)
                    t.join()


if "blocking" in sys.argv:
    blocking_edges()
    print("blocking TCP edges passed")
    sys.exit(0)


def threshold_edges():
    # There must be no early event or disarm for a below-threshold
    # prefix, even with another ready level-triggered source.
    for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
        for mode in (select.EPOLLET, select.EPOLLONESHOT, select.EPOLLET | select.EPOLLONESHOT):
            with socket.socket(family) as listener, socket.socket(family) as client:
                listener.bind((host, 0))
                listener.listen()
                client.connect(listener.getsockname())
                with listener.accept()[0] as peer, select.epoll() as group:
                    peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVLOWAT, 4)
                    ep = group.fileno()
                    group.register(peer, IN | mode)
                    alias = os.dup(peer.fileno())
                    key = peer.fileno()
                    trigger = os.eventfd(0, os.EFD_NONBLOCK)
                    peer.close()
                    try:
                        watch(ep, trigger, 0xfee1)
                        client.sendall(b"ab")
                        for nr in calls:
                            assert not wait(ep, 2, nr)
                        os.eventfd_write(trigger, 1)
                        for nr in calls:
                            assert wait(ep, 1, nr) == [(IN, 0xfee1)]
                        assert group.poll(.5, 2) == [(0xfee1, IN)]
                        assert os.eventfd_read(trigger) == 1
                        assert not wait(ep, 2)
                        client.sendall(b"cd")
                        assert group.poll(0, 2) == [(key, IN)]
                        assert not wait(ep, 2)
                        assert os.read(alias, 4) == b"abcd"
                        client.sendall(b"efgh")
                        if mode & select.EPOLLONESHOT:
                            assert not wait(ep, 2)
                            os.dup2(alias, key)
                            try:
                                group.modify(key, IN | mode)
                            finally:
                                os.close(key)
                        assert group.poll(0, 2) == [(key, IN)]
                        assert os.read(alias, 4) == b"efgh"
                    finally:
                        os.close(alias)
                        os.close(trigger)


if "edges" in sys.argv:
    threshold_edges()
    print("TCP epoll edges passed")
    sys.exit(0)


def repeated_files():
    # Keep the numeric descriptor and data words constant while the
    # underlying eventfd, registration or epoll instance changes.
    old = os.eventfd(1, os.EFD_NONBLOCK)
    target = os.dup(old)
    empty = os.eventfd(0, os.EFD_NONBLOCK)
    key = 0xffff0000aaaabbbb

    def verify(ep, expected):
        for nr in calls * 2:
            assert sorted(wait(ep, 4, nr)) == sorted(expected), (nr, expected)

    def changed_arguments(ep, ready):
        # The watch list is constant. Each wait still has its own
        # signed count and caller-supplied result range.
        buf = (c.c_ubyte * record.size)()
        good = c.addressof(buf)
        for nr in calls:
            timeout = (c.c_long * 2)() if nr == 441 else 0
            for n, addr, code in [(0, good, errno.EINVAL), (-1, good, errno.EINVAL),
                                  (178956971, good, errno.EINVAL), (1, -4, errno.EFAULT),
                                  (1, 0, errno.EFAULT if ready else 0)]:
                rc = libc.syscall(nr, ep, c.c_void_p(addr), n, timeout, None, c.c_size_t(8))
                assert rc == (-1 if code else 0) and (not code or c.get_errno() == code), (
                    nr, n, addr, code, rc, c.get_errno())

    try:
        with select.epoll() as a, select.epoll() as b:
            ep = a.fileno()
            watch(ep, target, key)
            verify(ep, [(IN, key)])
            changed_arguments(ep, True)
            assert os.eventfd_read(old) == 1
            verify(ep, [])
            changed_arguments(ep, False)
            os.eventfd_write(target, 1)
            watch(ep, target, 77, 3)
            verify(ep, [(IN, 77)])
            # Change just the opaque data after warming the set.
            watch(ep, target, key, 3)
            verify(ep, [(IN, key)])
            os.dup2(empty, target)
            watch(b.fileno(), target, key)
            verify(b.fileno(), [])
            # A closed slot still has a live alias in the first set.
            verify(ep, [(IN, key)])
            watch(ep, target, key)
            verify(ep, [(IN, key)])
            os.eventfd_write(empty, 1)
            verify(ep, [(IN, key), (IN, key)])
            os.close(old)
            old = -1
            verify(ep, [(IN, key)])
            event = record.pack(IN | select.EPOLLONESHOT, key)
            assert libc.epoll_ctl(ep, 3, target, event) == 0
            assert wait(ep, 1) == [(IN, key)]
            verify(ep, [])
            watch(ep, target, key, 3)
            verify(ep, [(IN, key)])
            # A level event can also complete a positive or unbounded wait.
            buf = (c.c_ubyte * record.size)()
            for nr in calls:
                timeout = (c.c_long * 2)(1, 0)
                duration = timeout if nr == 441 else 1000
                assert libc.syscall(nr, ep, buf, 1, duration, None, 8) == 1
                assert record.unpack(buf) == (IN, key)
                assert list(timeout) == [1, 0]
    finally:
        if old >= 0:
            os.close(old)
        os.close(target)
        os.close(empty)


def owned_files():
    # Both epolls watch the same live target. Only their user data
    # distinguishes them. Replace the newest birth slot after warming
    # the set, then do the same with an alias update and a range close.
    target = os.eventfd(1, os.EFD_NONBLOCK)
    try:
        with select.epoll() as source:
            other = source.fileno()
            watch(other, target, 11)
            for how in ("dup2", "dup3", "range", "close"):
                with select.epoll() as owner:
                    ep = owner.fileno()
                    watch(ep, target, 22)
                    for nr in calls * 2:
                        assert wait(ep, 1, nr) == [(IN, 22)]
                    alias = os.dup(ep)
                    try:
                        watch(alias, target, 33, 3)
                        for nr in calls * 2:
                            assert wait(ep, 1, nr) == [(IN, 33)]
                        assert libc.epoll_ctl(alias, 2, target, None) == 0
                        assert wait(ep, 1) == []
                        watch(alias, target, 44)
                        for nr in calls * 2:
                            assert wait(ep, 1, nr) == [(IN, 44)]
                    finally:
                        os.close(alias)
                    if how == "range":
                        assert libc.syscall(436, ep, ep, 0) == 0, c.get_errno()
                        assert os.dup(other) == ep
                    elif how == "close":
                        os.close(ep)
                        assert os.dup(other) == ep
                    elif how == "dup3":
                        assert libc.dup3(other, ep, os.O_CLOEXEC) == ep
                    else:
                        os.dup2(other, ep)
                    for nr in calls * 2:
                        assert wait(ep, 1, nr) == [(IN, 11)]
    finally:
        os.close(target)


def file_only():
    owned_files()
    repeated_files()
    # No Internet socket has been created. An idle pipe takes the
    # place of a below-threshold stream for the rotation checks.
    rd, wr = os.pipe()
    try:
        exercise(rd)
        with select.epoll() as group:
            ep = group.fileno()
            watch(ep, rd, 101)
            alias = os.dup(rd)
            os.close(rd)
            rd = alias
            for nr in calls:
                assert not wait(ep, 2, nr)
            os.write(wr, b"x")
            for nr in calls:
                assert wait(ep, 2, nr) == [(IN, 101)]
            assert os.read(rd, 1) == b"x"
            assert not wait(ep, 2)
            os.close(wr)
            wr = -1
            assert wait(ep, 2) == [(select.EPOLLHUP, 101)]
    finally:
        os.close(rd)
        if wr >= 0:
            os.close(wr)

    for mode in (select.EPOLLET, select.EPOLLONESHOT):
        fd = os.eventfd(1, os.EFD_NONBLOCK)
        try:
            with select.epoll() as group:
                group.register(fd, IN | mode)
                assert group.poll(0) == [(fd, IN)]
                assert not group.poll(0)
                assert os.eventfd_read(fd) == 1
                os.eventfd_write(fd, 1)
                if mode == select.EPOLLONESHOT:
                    assert not group.poll(0)
                    group.modify(fd, IN | mode)
                assert group.poll(0) == [(fd, IN)]
        finally:
            os.close(fd)


if "files" in sys.argv:
    file_only()
    print("file epoll passed")
    sys.exit(0)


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
