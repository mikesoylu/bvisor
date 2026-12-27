"""Child exit and TCP receive prefixes, also runnable on native Linux."""

import ctypes as c
import os
import signal
import socket
import struct
import time

lib = c.CDLL(None, use_errno=True)
data = c.create_string_buffer(4)
vec = (c.c_ulong * 2)(c.addressof(data), 4)
caught = []
original_mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGUSR2})
assert signal.SIGCHLD not in original_mask


def exercise(reader, writer, nr, flags, handler):
    msg = (c.c_ulong * 8)(0, 0, c.addressof(vec), 1)
    args = {45: (data, 4, flags, None, None),
            47: (msg, flags),
            299: (msg, 1, flags, None)}
    data.raw = b"...."
    caught.clear()
    writer.sendall(b"ab")
    before = signal.pthread_sigmask(signal.SIG_BLOCK, set())
    idle = os.fork()
    if not idle:
        time.sleep(.06)
        os._exit(0)
    sender = os.fork()
    if not sender:
        time.sleep(.19)
        writer.sendall(b"cd")
        os._exit(0)
    n = lib.syscall(nr, reader.fileno(), *args[nr])
    err = c.get_errno()
    after = signal.pthread_sigmask(signal.SIG_BLOCK, set())
    for pid in (idle, sender):
        assert os.waitpid(pid, 0) == (pid, 0)
    length = 2 if handler else 4
    assert before == after and signal.SIGUSR2 in after, (before, after)
    assert bool(caught) == handler, caught
    assert (n, msg[7]) == ((1, length) if nr == 299 else (length, 0)), (nr, flags, n, msg[7], err, data.raw)
    assert data.raw == (b"ab.." if handler else b"abcd")
    if handler:
        assert reader.recv(2) == b"cd"


with socket.socket() as server, socket.socket() as client:
    server.bind(("127.0.0.1", 0))
    server.listen()
    client.connect(server.getsockname())
    with server.accept()[0] as peer, peer.dup() as alias:
        peer.setsockopt(1, socket.SO_RCVTIMEO, struct.pack("ll", 2, 0))
        assert signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
        for nr in (45, 47, 299):
            exercise(alias, client, nr, socket.MSG_WAITALL, False)
        peer.setsockopt(1, socket.SO_RCVLOWAT, 4)
        exercise(peer, client, 47, 0, False)
        signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGCHLD})
        exercise(alias, client, 47, socket.MSG_WAITALL, False)
        signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGCHLD})
        signal.signal(signal.SIGCHLD, lambda number, frame: caught.append(number))
        signal.siginterrupt(signal.SIGCHLD, False)
        exercise(peer, client, 47, socket.MSG_WAITALL, True)
        signal.signal(signal.SIGCHLD, signal.SIG_DFL)

signal.pthread_sigmask(signal.SIG_SETMASK, original_mask)
print("stream child exits passed")
