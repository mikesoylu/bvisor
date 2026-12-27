"""Private TCP aliases, bounded writes, interruptions and signal delivery."""
import ctypes as ct
import errno
import os
import signal
import socket
import time


def aliases(writer, reader):
    with writer.dup() as left, reader.dup() as right:
        for nonblock in (False, True):
            left.setblocking(not nonblock)
            for count in (1, 65, 1024):
                data = bytes(i % 253 for i in range(count))
                vectors = [data[i:i + 1] for i in range(count)]
                assert os.writev(left.fileno(), vectors) == count
                assert right.recv(count, socket.MSG_WAITALL) == data
                assert os.write(left.fileno(), data * 4) == 4 * count
                assert right.recv(count * 4, socket.MSG_WAITALL) == data * 4
        left.setblocking(True)
        reply = os.writev(left.fileno(), [b"", b"after", b"", b""])
        assert reply == 5 and right.recv(5) == b"after"

        # Bad input must not leave any data in the stream or suppress
        # a synchronous signal if the next call targets a closed writer.
        libc = ct.CDLL(None, use_errno=True)
        bad = (ct.c_ulong * 2)(1, 1)
        assert libc.writev(left.fileno(), bad, 1) == -1 and ct.get_errno() == errno.EFAULT
        try:
            right.recv(1, socket.MSG_DONTWAIT)
            raise AssertionError("first input byte fault must not write")
        except BlockingIOError:
            pass


def interrupted(writer, reader):
    # Exercise an ordinary alias and an original range descriptor in the
    # same task. A cancelled notification must never consume a prefix twice.
    begin = time.monotonic()

    def tick(*_):
        if time.monotonic() - begin > 3:
            raise TimeoutError("interrupted stream failed to make progress")

    # Interrupt the transfers, not setup or destruction of the two
    # aliases. A close interrupted by SIGALRM cannot safely be retried.
    with writer.dup() as left, reader.dup() as right:
        previous = signal.signal(signal.SIGALRM, tick)
        signal.setitimer(signal.ITIMER_REAL, .003, .003)
        try:
            for index in range(64):
                payload = bytes([index]) * 1024
                source = left if index & 1 else writer
                sink = right if index & 2 else reader
                assert os.writev(source.fileno(), [payload[:17], payload[17:]]) == len(payload)
                a, b = bytearray(17), bytearray(1007)
                assert os.readv(sink.fileno(), [a, b]) == len(payload)
                assert a + b == payload
                assert os.write(sink.fileno(), payload) == len(payload)
                assert os.read(source.fileno(), len(payload)) == payload
        finally:
            # A tick can interrupt setitimer itself. Retry only teardown,
            # never a completed socket operation.
            while True:
                try:
                    signal.setitimer(signal.ITIMER_REAL, 0)
                    break
                except OSError as exc:
                    if exc.errno != errno.EINTR:
                        raise
            signal.signal(signal.SIGALRM, previous)


def shut(writer):
    previous = signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    blocked = signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGPIPE])
    try:
        with writer.dup() as alias:
            writer.shutdown(socket.SHUT_WR)
            for attempt in (lambda: os.write(alias.fileno(), b"p"),
                            lambda: os.writev(alias.fileno(), [b"q", b"r"])):
                try:
                    attempt()
                    raise AssertionError("expected EPIPE")
                except BrokenPipeError:
                    pass
                assert signal.SIGPIPE in signal.sigpending()
                assert signal.sigwait([signal.SIGPIPE]) == signal.SIGPIPE
    finally:
        signal.signal(signal.SIGPIPE, previous)
        signal.pthread_sigmask(signal.SIG_SETMASK, blocked)


for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
    with socket.socket(family) as listener, socket.socket(family) as client:
        listener.bind((host, 0))
        listener.listen()
        client.connect(listener.getsockname())
        with listener.accept()[0] as peer:
            aliases(client, peer)
            aliases(peer, client)
            if family == socket.AF_INET:
                interrupted(client, peer)
            shut(client)
            assert peer.recv(1) == b""
print("TCP alias writes passed")
