"""Private blocking receives, low descriptor aliases and socket deadlines."""
import ctypes as c
import errno
import os
import signal
import socket
import struct
import sys
import time

lib = c.CDLL(None, use_errno=True)
seen = []
signal.signal(signal.SIGALRM, lambda n, frame: seen.append(n))
signal.siginterrupt(signal.SIGALRM, False)
timeout = struct.pack("ll", 0, 450000)
data = c.create_string_buffer(8)
vec = (c.c_ulong * 6)(c.addressof(data) + 6, 2, 0, 0, c.addressof(data), 6)
kind = sys.argv[1] if len(sys.argv) > 1 else "recv"


def output():
    return data.raw[6:] + data.raw[:6] if kind == "readv" else data.raw


def receive(reader, flags=0):
    # Unused words must not become message flags or addresses.
    if kind == "read":
        return lib.syscall(0, reader.fileno(), data, 8, 0xffff, 123, 456)
    if kind == "readv":
        return lib.syscall(19, reader.fileno(), vec, 3, 0xffff, 123, 456)
    # addrlen is ignored without an address. High bits of flags are
    # outside the ABI, even on the path which redirects to a listener.
    return lib.syscall(45, reader.fileno(), data, 8, c.c_ulong(flags), None, c.c_ulong(123))


def interrupt(reader, expected):
    seen.clear()
    data.raw = b"." * 8
    signal.setitimer(signal.ITIMER_REAL, .05)
    try:
        n = receive(reader, 0x100000000)
        err = c.get_errno()
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    result = reader.fileno(), n, err, data.raw, seen
    assert seen == [signal.SIGALRM], result
    if expected:
        assert n == len(expected), result
    else:
        assert n == -1 and err == errno.EINTR, result
    assert output() == expected.ljust(8, b"."), result


with socket.socket() as server, socket.socket() as client:
    server.bind(("127.0.0.1", 0))
    server.listen()
    client.connect(server.getsockname())
    with server.accept()[0] as peer:
        for original, writer in ((client, peer), (peer, client)):
            with socket.socket(fileno=os.dup2(original.fileno(), 37)) as alias:
                for reader in (original, alias):
                    if kind != "recv":
                        reader.setblocking(False)
                    assert receive(reader, socket.MSG_DONTWAIT) == -1 and c.get_errno() == errno.EAGAIN
                    reader.setblocking(True)
                    reader.setsockopt(1, socket.SO_RCVTIMEO, timeout)
                    interrupt(reader, b"")
                    reader.setsockopt(1, socket.SO_RCVLOWAT, 4)
                    writer.sendall(b"ab")
                    interrupt(reader, b"ab")
                    reader.setsockopt(1, socket.SO_RCVTIMEO, struct.pack("ll", 0, 70000))
                    writer.sendall(b"cde")
                    data.raw = b"." * 8
                    start = time.monotonic()
                    assert receive(reader) == 3 and output() == b"cde.....", (kind, output())
                    assert time.monotonic() - start >= .03
                    reader.setsockopt(1, socket.SO_RCVLOWAT, 1)
                    reader.setsockopt(1, socket.SO_RCVTIMEO, bytes(16))

                # With no timeout SA_RESTART waits for the writer.
                child = os.fork()
                if not child:
                    time.sleep(.16)
                    writer.sendall(b"xyz")
                    os._exit(0)
                seen.clear()
                signal.setitimer(signal.ITIMER_REAL, .04)
                try:
                    assert receive(alias, socket.MSG_NOSIGNAL) == 3, (data.raw, c.get_errno())
                finally:
                    signal.setitimer(signal.ITIMER_REAL, 0)
                assert seen == [signal.SIGALRM] and output()[:3] == b"xyz"
                assert os.waitpid(child, 0) == (child, 0)
                writer.sendall(b"123456")
                assert alias.recv(6) == b"123456"

print("blocking TCP receives passed")
