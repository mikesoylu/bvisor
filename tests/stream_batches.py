"""Linux reference for short, timed and interrupted TCP recvmmsg."""
import ctypes as c
import errno
import signal
import socket
import struct
import sys


lib = c.CDLL(None, use_errno=True)
seen = []
signal.signal(signal.SIGALRM, lambda number, frame: seen.append(number))
sentinel = 0xfeedcafe


def batch(writer, reader, lengths, payload, timed, alarm, flags=socket.MSG_WAITALL, pending=0):
    count = len(lengths)
    data = c.create_string_buffer(b"." * 16, 16)
    vectors = (c.c_ulong * (2 * count))()
    headers = (c.c_ulong * (8 * count))()
    offset = 0
    for i, length in enumerate(lengths):
        vectors[2*i] = c.addressof(data) + offset
        vectors[2*i+1] = length
        headers[8*i+2] = c.addressof(vectors) + 16*i
        headers[8*i+3] = 1
        headers[8*i+7] = sentinel
        offset += length
    assert offset <= len(data)
    timeout = (c.c_long * 2)(2, 0)
    seen.clear()
    writer.sendall(payload)
    c.set_errno(0)
    if alarm:
        signal.setitimer(signal.ITIMER_REAL, .070)
    try:
        n = lib.syscall(299, reader.fileno(), headers, count, flags, timeout if timed else None)
        code = c.get_errno()
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    results = headers[7::8]
    info = (reader.fileno(), flags, lengths, timed, alarm, n, code, list(timeout), results, seen, data.raw)
    assert seen == ([signal.SIGALRM] if alarm else []), info
    assert data.raw == payload.ljust(len(data), b"."), info
    remaining = len(payload)
    expected = []
    for length in lengths:
        if not remaining:
            break
        expected.append(min(remaining, length))
        remaining -= expected[-1]
    if expected:
        assert n == len(expected), info
    else:
        assert n == -1 and code == (errno.EINTR if alarm else errno.EAGAIN), info
    assert results == expected + [sentinel] * (count - len(expected)), info
    if timed and expected:
        assert 0 <= timeout[0] < 2 and 0 <= timeout[1] < 10**9, info
    else:
        assert list(timeout) == [2, 0], info
    # The error belongs to the open socket. Reading it on another
    # descriptor consumes it exactly once.
    with reader.dup() as copy:
        error = copy.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        assert error == pending, (info, error, pending)
    assert reader.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0
    writer.sendall(b"!")
    assert reader.recv(16) == b"!", info


with socket.socket() as listener, socket.socket() as client:
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    client.connect(listener.getsockname())
    with listener.accept()[0] as peer, peer.dup() as alias:
        for reader, writer in ((alias, client), (client, peer)):
            for alarm in ([False] if "timeout" in sys.argv else [False, True]):
                value = (2, 0) if alarm else (0, 60000)
                reader.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, struct.pack("ll", *value))
                batch(writer, reader, [8], b"abcde", False, alarm)
                batch(writer, reader, [2, 8], b"abcde", True, alarm)
                batch(writer, reader, [2, 4, 4], b"ab", False, alarm, 0, errno.EINTR if alarm else 0)
                batch(writer, reader, [2, 8], b"", True, alarm)
            if "timeout" not in sys.argv:
                reader.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, struct.pack("ll", 0, 0))
                batch(writer, reader, [2, 4, 4], b"ab", True, True, 0, 512)
print("short TCP batches passed")
