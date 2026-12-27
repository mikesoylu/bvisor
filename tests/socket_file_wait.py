"""Mixed IP waits keep the short prefix hidden until a genuine wakeup."""
import ctypes as c
import errno
import mmap
import os
import resource
import select
import signal
import socket
import struct
import sys
import threading
import time

libc = c.CDLL(None, use_errno=True)
IN = select.POLLIN
OUT = select.POLLOUT
PRI = select.POLLPRI


def poll(nr, entries, ms):
    rows = (c.c_uint64 * len(entries))(*(fd | (mask << 32) for fd, mask in entries))
    timeout = (c.c_long * 2)(ms // 1000, ms % 1000 * 1_000_000)
    rc = libc.syscall(nr, rows, len(rows), timeout if nr == 271 else ms, 0, 8)
    assert rc >= 0, (nr, rc, c.get_errno())
    assert [(v & 0xffffffff, v >> 32 & 0xffff) for v in rows] == entries
    ready = [v >> 48 for v in rows]
    assert rc == sum(bool(x) for x in ready), (rc, ready)
    if nr == 271:
        assert 0 <= timeout[0] * 1_000_000_000 + timeout[1] <= ms * 1_000_000
    return ready


def select_bits(nr, read, write, exceptional, ms):
    size = 1 + max(read + write + exceptional)
    sets = []
    for fds in (read, write, exceptional):
        bits = (c.c_ulong * ((size + 63) // 64))()
        for fd in fds:
            bits[fd // 64] |= 1 << (fd % 64)
        sets.append(bits if fds else None)
    scale = 1000 if nr == 23 else 1_000_000
    timeout = (c.c_long * 2)(ms // 1000, (ms % 1000) * scale)
    # pselect6 takes a pointer as its sixth argument. Give the
    # variadic syscall wrapper a full-width null in that stack slot.
    rc = libc.syscall(nr, size, *sets, timeout, c.c_void_p())
    assert rc >= 0, (nr, c.get_errno())
    result = [{fd for fd in range(size) if bits and bits[fd // 64] & (1 << (fd % 64))} for bits in sets]
    assert rc == sum(map(len, result)), (rc, result)
    assert 0 <= timeout[0] * 1000 * scale + timeout[1] <= ms * scale
    return result


def delayed(operation, wait, expected):
    errors = []

    def trigger():
        time.sleep(.025)
        try:
            operation()
        except BaseException as exc:
            errors.append(exc)

    worker = threading.Thread(target=trigger)
    worker.start()
    try:
        result = wait()
    finally:
        worker.join()
    if errors:
        raise errors[0]
    assert result == expected, (result, expected)


def auxiliary(peer, fd, trigger, drain):
    alias = os.dup(fd)
    entries = [(peer, IN), (fd, IN), (alias, IN)]
    try:
        with select.epoll() as ep:
            for target, mask in entries:
                ep.register(target, mask)
            for nr in (7, 271):
                assert poll(nr, entries, 12) == [0, 0, 0]
                delayed(trigger, lambda: poll(nr, entries, 1200), [0, IN, IN])
                assert poll(nr, entries, 0) == [0, IN, IN]
                drain(alias)
            for nr in (23, 270):
                delayed(trigger, lambda: select_bits(nr, [peer, fd, alias], [], [], 1200),
                        [{fd, alias}, set(), set()])
                drain(fd)
            assert not ep.poll(.012)
            delayed(trigger, lambda: dict(ep.poll(1.2)), {fd: IN, alias: IN})
            assert dict(ep.poll(0)) == {fd: IN, alias: IN}
            drain(alias)
            assert not ep.poll(0)
    finally:
        os.close(alias)


def copyout_faults(peer, fd):
    # A successful first store is final when writefds is read-only.
    width = (max(peer, fd) + 64) // 64
    with mmap.mmap(-1, mmap.PAGESIZE, flags=mmap.MAP_PRIVATE) as page:
        ptr = c.c_void_p(c.addressof(c.c_char.from_buffer(page)))
        output = (c.c_ulong * width)()
        output[fd // 64] = 1 << (fd % 64)
        page[:c.sizeof(output)] = bytes(output)
        assert libc.mprotect(ptr, mmap.PAGESIZE, mmap.PROT_READ) == 0
        for nr in (23, 270):
            read = (c.c_ulong * width).from_buffer_copy(output)
            read[peer // 64] |= 1 << (peer % 64)
            timeout = (c.c_long * 2)()
            rc = libc.syscall(nr, max(peer, fd) + 1, read, ptr, None, timeout, None)
            assert rc == -1 and c.get_errno() == errno.EFAULT, (nr, rc, c.get_errno())
            assert bytes(read) == bytes(output) and page[:c.sizeof(output)] == bytes(output)


def alias_wait(peer, fd):
    slots = [os.dup(fd) for _ in range(8)]
    reader, writer = os.pipe()
    try:
        for nr in (23, 270):
            all_files = set(slots)
            watched = slots + [peer]
            assert select_bits(nr, watched, slots, [], 0) == [all_files, all_files, set()]
            # Reuse the middle number for an unrelated, initially
            # empty read end. An earlier file mask cannot survive.
            number = slots[3]
            os.dup2(reader, number)
            ready = all_files - {number}
            assert select_bits(nr, watched, slots, [], 0) == [ready, ready, set()]
            os.write(writer, b'x')
            assert select_bits(nr, watched, slots, [], 0) == [all_files, ready, set()]
            assert os.read(number, 1) == b'x'
            os.dup2(fd, number)
            assert select_bits(nr, watched, slots, [], 0) == [all_files, all_files, set()]
    finally:
        os.close(reader)
        os.close(writer)
        for number in slots:
            os.close(number)


def memory_wait(peer, fd):
    for nr in (7, 271):
        before = time.monotonic()
        assert poll(nr, [(fd, PRI), (peer, IN)], 20) == [0, 0]
        assert time.monotonic() - before >= .015
    for nr in (23, 270):
        assert select_bits(nr, [peer, fd], [fd], [peer, fd], 500) == [{fd}, {fd}, set()]
        before = time.monotonic()
        assert select_bits(nr, [peer], [], [fd], 20) == [set(), set(), set()]
        assert time.monotonic() - before >= .015


def local_files(peer):
    for name in ('/tmp', '/usr', '/usr/bin/python3', '/etc/hosts', '/dev/null',
                 '/dev/zero', '/dev/full', '/dev/urandom', '/dev/random'):
        fd = os.open(name, os.O_RDONLY)
        try:
            # The random device has its own readiness method. It must
            # not inherit the mask of null, zero, full and urandom.
            expected = 0x41 if os.fstat(fd).st_rdev == 0x108 else 0x145
            for nr in (7, 271):
                got = poll(nr, [(fd, 0x145), (peer, IN)], 0)
                assert got == [expected, 0], (name, nr, got)
            for nr in (23, 270):
                got = select_bits(nr, [peer, fd], [fd], [fd], 0)
                assert got == [{fd}, {fd} if expected & OUT else set(), set()], (name, nr, got)
        finally:
            os.close(fd)


def watch_wait(peer):
    path = b'/tmp/wake-file-%d' % os.getpid()
    os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600))
    fd = libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
    assert fd >= 0, c.get_errno()
    try:
        wd = libc.inotify_add_watch(fd, path, 0x20)
        assert wd >= 0, c.get_errno()

        def drain(alias):
            assert struct.unpack('iIII', os.read(alias, 64)) == (wd, 0x20, 0, 0)

        auxiliary(peer, fd, lambda: os.close(os.open(path, os.O_RDONLY)), drain)
    finally:
        os.close(fd)
        os.unlink(path)


def queue_wait(peer):
    attr = (c.c_long * 8)(0, 1, 16, 0)
    name = b'/queue-wake-%d' % os.getpid()
    fd = libc.mq_open(name, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NONBLOCK, 0o600, attr)
    assert fd >= 0, c.get_errno()
    assert libc.mq_unlink(name) == 0

    def send():
        assert libc.mq_send(fd, b'x', 1, 3) == 0, c.get_errno()

    def drain(alias):
        body = c.create_string_buffer(16)
        priority = c.c_uint()
        assert libc.mq_receive(alias, body, len(body), c.byref(priority)) == 1
        assert body.value == b'x' and priority.value == 3

    try:
        auxiliary(peer, fd, send, drain)
        both = 0x145
        assert poll(271, [(fd, both), (peer, IN)], 0) == [0x104, 0]
        send()
        # Register while full. The subsequent receive changes the
        # pinned depth without firing the one-shot notification.
        if '--tracked' in sys.argv:
            notice = struct.pack('=Qii48x', 0, 0, 1)
            assert libc.syscall(244, fd, notice) == 0, c.get_errno()
        assert poll(271, [(fd, both), (peer, IN)], 0) == [0x41, 0]
        delayed(lambda: drain(fd), lambda: poll(7, [(fd, OUT), (peer, IN)], 1200), [OUT, 0])
        assert poll(7, [(fd, both), (peer, IN)], 0) == [0x104, 0]
        if '--tracked' in sys.argv:
            assert libc.syscall(244, fd, None) == 0, c.get_errno()
    finally:
        os.close(fd)


def signal_wait(peer):
    first, other = signal.SIGUSR1, signal.SIGUSR2
    old = signal.pthread_sigmask(signal.SIG_BLOCK, {first, other})

    def install(fd, sig):
        mask = c.c_ulong(1 << (sig - 1))
        new = libc.syscall(289, fd, c.byref(mask), 8, os.O_NONBLOCK)
        assert new >= 0 and (fd < 0 or fd == new), (new, c.get_errno())
        return new

    def drain(alias):
        data = os.read(alias, 128)
        assert len(data) == 128 and struct.unpack_from('I', data)[0] == first

    fd = install(-1, first)
    alias = os.dup(fd)
    try:
        auxiliary(peer, fd, lambda: os.kill(os.getpid(), first), drain)
        # A signal targeted at the waiting thread must stay pending
        # across a nonmatching selector and become visible on rearm.
        install(alias, other)
        signal.pthread_kill(threading.get_ident(), first)
        entries = [(fd, IN), (peer, IN)]
        assert poll(271, entries, 12) == [0, 0]
        delayed(lambda: install(alias, first), lambda: poll(7, entries, 1200), [IN, 0])
        drain(alias)
        assert not signal.sigpending().intersection({first, other})
        # Vary arrival time during the initial scan. With no competing
        # consumer, aliases should see one snapshot of the same queue.
        copies = [os.dup(fd) for _ in range(12)]
        try:
            group = [(peer, IN)] + [(copy, IN) for copy in copies]
            for i in range(12):
                timer = threading.Timer(.00004 * i, os.kill, args=(os.getpid(), first))
                timer.start()
                try:
                    result = poll(7 if i % 2 else 271, group, 1200)
                finally:
                    timer.join()
                # Linux can sample aliases on opposite sides of the
                # arrival. Blood promises one initial queue snapshot.
                assert result[0] == 0 and IN in result, result
                if '--snapshot' in sys.argv:
                    assert result == [0] + [IN] * len(copies), result
                assert poll(271, group, 0) == [0] + [IN] * len(copies)
                drain(fd)
        finally:
            for copy in copies:
                os.close(copy)
    finally:
        os.close(alias)
        os.close(fd)
        # Preserve the original assertion if a test failed mid-signal.
        if first in signal.sigpending():
            signal.sigtimedwait({first}, 0)
        signal.pthread_sigmask(signal.SIG_SETMASK, old)


def limited(sock):
    prior = resource.getrlimit(resource.RLIMIT_NOFILE)
    try:
        resource.setrlimit(resource.RLIMIT_NOFILE, (4, prior[1]))
        for nr in (7, 271):
            rows = (c.c_uint64 * 5)(sock.fileno() | IN << 32, *([0xffffffffffffffff] * 4))
            original = bytes(rows)
            timeout = (c.c_long * 2)()
            assert libc.syscall(nr, rows, len(rows), timeout if nr == 271 else 0, 0, 8) == -1
            assert c.get_errno() == errno.EINVAL and bytes(rows) == original
            if nr == 271:
                assert libc.syscall(nr, rows, len(rows), 1, 0, 8) == -1
                assert c.get_errno() == errno.EFAULT and bytes(rows) == original
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, prior)


file = os.memfd_create('mixed')
for family, host in ((socket.AF_INET, '127.0.0.1'), (socket.AF_INET6, '::1')):
    with socket.socket(family) as listener, socket.socket(family) as client:
        limited(client)
        listener.bind((host, 0))
        listener.listen()
        client.connect(listener.getsockname())
        with listener.accept()[0] as peer:
            peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVLOWAT, 4)
            peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, struct.pack('ll', 1, 0))
            client.sendall(b'ab')
            assert peer.recvmsg(2, 0, socket.MSG_PEEK | socket.MSG_WAITALL)[0] == b'ab'
            fd = peer.fileno()
            memory_wait(fd, file)
            copyout_faults(fd, file)
            alias_wait(fd, file)
            local_files(fd)
            watch_wait(fd)
            queue_wait(fd)
            signal_wait(fd)
            delayed(lambda: client.sendall(b'cd'), lambda: poll(271, [(fd, IN), (file, PRI)], 1200), [IN, 0])
            assert peer.recv(4) == b'abcd'
    with socket.socket(family, socket.SOCK_DGRAM) as udp:
        with socket.socket(family, socket.SOCK_DGRAM) as target:
            target.bind((host, 0))
            udp.connect(target.getsockname())
        udp.send(b'closed')
        for nr in (23, 270):
            assert select_bits(nr, [udp.fileno(), file], [file], [], 500) == [
                {file, udp.fileno()}, {file}, set()]
        assert udp.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == errno.ECONNREFUSED
os.close(file)
print('mixed socket waits passed')
