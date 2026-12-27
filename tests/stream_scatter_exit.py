"""A final TCP write followed by SIGCHLD must survive a scattered read."""
import ctypes as c
import os
import signal
import socket
import time


def expired(sig, frame):
    pass


signal.signal(signal.SIGALRM, expired)
# The alarm bounds a lost read. A child exit before the first byte
# should restart the original call.
signal.signal(signal.SIGCHLD, expired)
signal.siginterrupt(signal.SIGCHLD, False)
lib = c.CDLL(None, use_errno=True)
payload = bytes(range(256)) * 32
expected = b"".join(payload[i:i + 8] + b"!" for i in range(0, len(payload), 8))
out = c.create_string_buffer(len(expected))
vector = (c.c_ulong * 2048)()
for i in range(1024):
    vector[2*i] = c.addressof(out) + 9*i
    vector[2*i + 1] = 8

with socket.socket() as server, socket.socket() as sender:
    server.bind(("127.0.0.1", 0))
    server.listen()
    sender.connect(server.getsockname())
    with server.accept()[0] as reader, socket.socket(fileno=os.dup2(reader.fileno(), 37)) as alias:
        for i in range(32):
            fd = (alias if i % 2 else reader).fileno()
            out.raw = b"!" * len(out)
            child = os.fork()
            if child == 0:
                time.sleep(.015)
                sender.sendall(payload)
                os._exit(0)
            signal.setitimer(signal.ITIMER_REAL, 1)
            try:
                count = lib.syscall(19, fd, vector, 1024)
                error = c.get_errno()
            finally:
                signal.setitimer(signal.ITIMER_REAL, 0)
            assert os.waitpid(child, 0) == (child, 0)
            assert count == len(payload), (i, fd, count, error, out.raw[:40])
            assert out.raw == expected, (i, fd, count, out.raw[:40])
            try:
                pending = reader.recv(1, socket.MSG_DONTWAIT)
            except BlockingIOError:
                continue
            raise AssertionError(pending)

print("TCP child scatter passed")
