"""Large nonblocking writes and reads on anonymous pipes and tmpfs FIFOs."""

import fcntl
import os
import signal
import sys
import tempfile


page = os.sysconf("SC_PAGE_SIZE")
assert page == 4096
payload = bytes(range(256)) * 256 + b"!"
repeats = int(sys.argv[1])


def pair(directory, mode):
    if mode in ("plain", "packet"):
        return os.pipe2(os.O_NONBLOCK | (os.O_DIRECT if mode == "packet" else 0))
    path = directory + "/" + mode
    os.mkfifo(path)
    reader = os.open(path, os.O_NONBLOCK | os.O_RDONLY)
    writer = os.open(path, os.O_NONBLOCK | os.O_WRONLY)
    if mode == "unlinked":
        os.unlink(path)
    return reader, writer


def send(fd, n, vector):
    if vector:
        return os.writev(fd, [payload[:5], b"", payload[5:4095], payload[4095:n]])
    return os.write(fd, payload[:n])


def drain(rd, size, packet):
    parts = []
    while size:
        a, b = bytearray(17), bytearray(8192)
        n = os.readv(rd, [a, b])
        assert 0 < n <= size
        if packet:
            assert n == min(size, page), (n, size)
        parts.append((a + b)[:n])
        size -= n
    return b"".join(parts)


def blocked(fn, *args):
    try:
        fn(*args)
    except BlockingIOError:
        return
    raise AssertionError("expected EAGAIN")


with tempfile.TemporaryDirectory(dir="/tmp") as directory:
    for mode in ("plain", "packet", "named", "unlinked"):
        rd, wr = pair(directory, mode)
        alias = os.dup(wr)
        os.close(wr)
        capacity = fcntl.fcntl(rd, fcntl.F_GETPIPE_SZ)
        assert capacity >= page
        # Linux does not advertise FMODE_NOWAIT on named FIFOs. Run
        # them in both controls, independent of the worker counters.
        for _ in range(repeats if mode in ("plain", "packet") else 3):
            for n in (4097, 8191, 8192, 8193, 65535, 65536):
                for vector in (False, True):
                    sent = send(alias, n, vector)
                    assert sent == min(capacity, n), (mode, capacity, n, sent)
                    assert drain(rd, sent, mode == "packet") == payload[:sent]
        # One slot left, even with an arbitrarily deep pipe. Never retry
        # the partial result or disturb the prefix already in the pipe.
        for _ in range(capacity // page - 1):
            assert os.write(alias, b"_" * page) == page
        assert send(alias, 65536, True) == page
        blocked(send, alias, 65536, False)
        assert drain(rd, capacity, mode == "packet") == b"_" * (capacity - page) + payload[:page]
        blocked(os.read, rd, 8192)
        # The first byte beyond the worker limit must still transfer.
        sent = send(alias, 65537, True)
        assert sent == min(capacity, 65537)
        assert drain(rd, sent, mode == "packet") == payload[:sent]
        assert not os.get_blocking(alias)
        os.close(alias)
        assert os.read(rd, 1) == b""
        os.close(rd)

    rd, wr = pair(directory, "broken")
    os.close(rd)
    signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGPIPE})
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    try:
        send(wr, 8192, True)
    except BrokenPipeError:
        pass
    else:
        raise AssertionError("missing EPIPE")
    info = signal.sigtimedwait({signal.SIGPIPE}, 1)
    assert info and info.si_signo == signal.SIGPIPE, info
    assert signal.SIGPIPE not in signal.sigpending()
    os.close(wr)
