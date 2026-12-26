"""Check datagram queue ownership and optionally stress signal interruption."""
import ctypes as ct
import errno
import os
import signal
import socket
import sys
import time


libc = ct.CDLL(None, use_errno=True)
assert sys.argv[1:] in ([], ['--stress'], ['--raw'], ['--parked'])
stress = sys.argv[1:] == ['--stress']


def disarm():
    while True:
        try:
            signal.setitimer(signal.ITIMER_REAL, 0)
            break
        except OSError as exc:
            if exc.errno != errno.EINTR:
                raise


def raw_interruptions():
    # libc exposes EINTR before a Python socket wrapper can retry it.
    # Record what was visible in the destination on that exact attempt.
    with socket.socket(type=socket.SOCK_DGRAM) as sender, socket.socket(type=socket.SOCK_DGRAM) as receiver:
        receiver.bind(('127.0.0.1', 0))
        sender.connect(receiver.getsockname())
        receiver.setblocking(False)
        signal.signal(signal.SIGALRM, lambda *_: None)
        signal.siginterrupt(signal.SIGALRM, True)
        buf = ct.create_string_buffer(64)
        interrupted = copied = 0
        for step in range(50):
            for i in range(128):
                assert sender.send(bytes([i]) * 64) == 64
            index = 0
            previous = None
            signal.setitimer(signal.ITIMER_REAL, .0005, .0005)
            try:
                while index < 128:
                    buf[0] = 255
                    size = libc.recv(receiver.fileno(), buf, 64, socket.MSG_DONTWAIT)
                    code, value = ct.get_errno(), buf.raw[0]
                    if size == -1 and code == errno.EINTR:
                        interrupted += 1
                        if value != 255:
                            copied += 1
                            previous = (index, value, size, code)
                        continue
                    assert size == 64 and value == index, (step, index, size, value, previous)
                    index += 1
                    previous = None
            finally:
                disarm()
        print(f'6400 datagrams, {interrupted} interrupted attempts, {copied} interrupted after copyout')


if sys.argv[1:] == ['--raw']:
    raw_interruptions()
    sys.exit(0)


class Iov(ct.Structure):
    _fields_ = [('address', ct.c_void_p), ('length', ct.c_size_t)]


class Msg(ct.Structure):
    _fields_ = [('name', ct.c_void_p), ('namelen', ct.c_uint), ('iov', ct.POINTER(Iov)),
                ('iovlen', ct.c_size_t), ('ancillary', ct.c_void_p), ('size', ct.c_size_t),
                ('flags', ct.c_uint), ('padding', ct.c_uint), ('length', ct.c_uint)]


assert ct.sizeof(Msg) == 64 and Msg.length.offset == 56


def blocking_interruptions():
    """Deliver one packet per wait while SIGALRM repeatedly interrupts the caller."""
    import threading
    wake = threading.Event()
    done = threading.Event()
    n = 240

    def payload(i):
        return i.to_bytes(2, 'little') * 17

    def feed():
        signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGALRM})
        for i in range(n):
            assert wake.wait(2)
            wake.clear()
            if done.is_set():
                return
            time.sleep(.008 if not i else .0003 + (i % 5) * .00015)
            assert sender.send(payload(i)) == 34

    with socket.socket(type=socket.SOCK_DGRAM) as sender, socket.socket(type=socket.SOCK_DGRAM) as receiver:
        receiver.bind(('127.0.0.1', 0))
        sender.connect(receiver.getsockname())
        fd = receiver.fileno()
        assert 512 <= fd < 1024
        buf = ct.create_string_buffer(64)
        iov = Iov(ct.addressof(buf), len(buf))
        address = ct.create_string_buffer(128)
        marker = 0
        signal.signal(signal.SIGALRM, lambda *_: None)
        signal.siginterrupt(signal.SIGALRM, True)
        worker = threading.Thread(target=feed, daemon=True)
        worker.start()
        signal.setitimer(signal.ITIMER_REAL, .0009, .0009)
        try:
            for i in range(n):
                # Exercise handler-only and restartable waits.
                if i == n // 2:
                    signal.siginterrupt(signal.SIGALRM, False)
                until = time.monotonic() + 2
                wake.set()
                while True:
                    assert time.monotonic() < until, ('lost reply', i)
                    ct.memset(buf, 0xff, len(buf))
                    method = i % 6
                    if method == 0:
                        size = libc.recv(fd, buf, len(buf), 0)
                    elif method == 1:
                        size = libc.read(fd, buf, len(buf))
                    elif method == 2:
                        size = libc.readv(fd, ct.byref(iov), 1)
                    elif method == 3:
                        length = ct.c_uint(len(address))
                        size = libc.recvfrom(fd, buf, len(buf), 0, address, ct.byref(length))
                        if size >= 0:
                            assert length.value == 16
                    else:
                        msg = Msg(iov=ct.pointer(iov), iovlen=1)
                        if method == 4:
                            size = libc.recvmsg(fd, ct.byref(msg), 0)
                        else:
                            count = libc.recvmmsg(fd, ct.byref(msg), 1, 0, None)
                            size = msg.length if count == 1 else count
                    if size < 0 and ct.get_errno() == errno.EINTR:
                        marker += 1
                        continue
                    assert size == 34 and buf.raw[:size] == payload(i), (i, size, ct.get_errno(), buf.raw[:6])
                    break
        finally:
            disarm()
            done.set()
            wake.set()
            worker.join(2)
        assert not worker.is_alive() and marker > 0
        assert libc.recv(fd, buf, len(buf), socket.MSG_DONTWAIT) == -1 and ct.get_errno() == errno.EAGAIN


if sys.argv[1:] == ['--parked']:
    blocking_interruptions()
    print('Interrupted blocking receives passed')
    sys.exit(0)


def batch(receiver, want):
    out = [ct.create_string_buffer(2048) for _ in want]
    parts = [Iov(ct.addressof(buf), len(buf)) for buf in out]
    messages = (Msg * len(parts))()
    for i, part in enumerate(parts):
        messages[i].iov = ct.pointer(part)
        messages[i].iovlen = 1
    while True:
        n = libc.recvmmsg(receiver.fileno(), messages, len(parts), socket.MSG_DONTWAIT, None)
        if n >= 0 or ct.get_errno() != errno.EINTR:
            break
    assert n == len(parts), (n, ct.get_errno())
    assert [buf.raw[:m.length] for buf, m in zip(out, messages)] == want


def interrupted(receiver, expected):
    start = time.monotonic()

    def tick(*_):
        if time.monotonic() - start > 3:
            raise TimeoutError('datagram receive made no progress')

    if stress:
        signal.signal(signal.SIGALRM, tick)
        signal.setitimer(signal.ITIMER_REAL, .001, .001)
    try:
        for i, value in enumerate(expected[:36]):
            method = i % 6
            if method == 0:
                data = receiver.recv(2048)
            elif method == 1:
                data = receiver.recvmsg(2048)[0]
            elif method == 2:
                data = os.read(receiver.fileno(), 2048)
            elif method == 3:
                a, b = bytearray(3), bytearray(2048)
                n = os.readv(receiver.fileno(), [a, b])
                data = (a + b)[:n]
            elif method == 4:
                data = receiver.recvfrom(2048)[0]
            else:
                assert receiver.recv(1, socket.MSG_PEEK) == value[:1]
                data = receiver.recvmsg(2048)[0]
            assert data == value, (i, method, data[:8], value[:8])
        for i in range(36, len(expected), 4):
            batch(receiver, expected[i:i + 4])
    finally:
        if stress:
            disarm()
    try:
        receiver.recv(1)
        raise AssertionError('unexpected packet')
    except BlockingIOError:
        pass


for family, host in ((socket.AF_INET, '127.0.0.1'), (socket.AF_INET6, '::1')):
    with socket.socket(family, socket.SOCK_DGRAM) as sender, socket.socket(family, socket.SOCK_DGRAM) as receiver:
        receiver.bind((host, 0))
        receiver.setblocking(False)
        sender.connect(receiver.getsockname())
        for run in range(3):
            expected = [bytes([i]) * (0, 17, 33, 257, 1, 1453, 91)[(i + run) % 7] for i in range(64)]
            for packet in expected:
                assert sender.send(packet) == len(packet)
            interrupted(receiver, expected)


# Use libc directly so Python cannot retry a cancelled notification
# before we inspect the visible queue through a duplicate.
def parked(receiver, sender):
    import select
    import struct
    import threading
    extras = []

    def packet(n):
        return bytes([n]) * n

    def take(count):
        out = [ct.create_string_buffer(64) for _ in range(count)]
        parts = [Iov(ct.addressof(buf), len(buf)) for buf in out]
        messages = (Msg * count)()
        for i, part in enumerate(parts):
            messages[i].iov = ct.pointer(part)
            messages[i].iovlen = 1
        result = libc.recvmmsg(receiver.fileno(), messages, count, 0, None)
        error = ct.get_errno()
        return result, error, [buf.raw[:m.length] for buf, m in zip(out, messages)]

    def send(values):
        for n in values:
            assert sender.send(packet(n)) == n

    receiver.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, struct.pack('ll', 0, 350000))
    signal.signal(signal.SIGALRM, lambda *_: None)
    signal.siginterrupt(signal.SIGALRM, True)
    with receiver.dup() as alias:
        for values in ((7, 0, 3), (5, 4), (0, 9)):
            send(values)
            signal.setitimer(signal.ITIMER_REAL, .030)
            try:
                result, error, visible = take(len(values) + 1)
            finally:
                signal.setitimer(signal.ITIMER_REAL, 0)
            assert (result, error) == (-1, errno.EINTR), (result, error)
            assert visible[:-1] == [packet(n) for n in values]
            assert select.select([alias], [], [], .5)[0]
            assert [alias.recv(64, socket.MSG_DONTWAIT) for _ in values] == visible[:-1]
            assert not select.select([alias], [], [], 0)[0]

        # A timeout is an accepted short batch. It must free the charge
        # once and must not restore those packets on the next call.
        receiver.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, struct.pack('ll', 0, 15000))
        send([5, 2])
        result, _, visible = take(3)
        assert result == 2 and visible[:2] == [packet(5), packet(2)]
        assert not select.select([alias], [], [], 0)[0]

        receiver.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, struct.pack('ll', 1, 0))
        send([1])

        def finish():
            until = time.monotonic() + .5
            for n in (3, 4):
                while select.select([alias], [], [], 0)[0]:
                    assert time.monotonic() < until
                    time.sleep(.001)
                send([n])
                extras.append(n)

        task = threading.Thread(target=finish)
        task.start()
        result, _, visible = take(3)
        task.join(2)
        assert extras == [3, 4] and result == 3 and visible == [packet(1), packet(3), packet(4)]
        assert not select.select([alias], [], [], 0)[0]

        # A tiny queue cannot safely hold a partial batch plus the next
        # maximum-size datagram. It must return its prefix immediately.
        receiver.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        send([4])
        signal.setitimer(signal.ITIMER_REAL, .2)
        try:
            result, _, visible = take(2)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
        assert result == 1 and visible[0] == packet(4)
        assert not select.select([alias], [], [], 0)[0]


for family, host in ((socket.AF_INET, '127.0.0.1'), (socket.AF_INET6, '::1')):
    with socket.socket(family, socket.SOCK_DGRAM) as sender, socket.socket(family, socket.SOCK_DGRAM) as receiver:
        receiver.bind((host, 0))
        sender.connect(receiver.getsockname())
        parked(receiver, sender)
print('UDP receipt checks passed')
