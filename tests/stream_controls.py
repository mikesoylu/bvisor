"""MSG_WAITALL payloads, timestamps and TCP_INQ on partial deliveries."""
import ctypes as c
import errno
import select
import signal
import socket
import struct
import sys
import threading
import time


lib = c.CDLL(None, use_errno=True)
seen = []
signal.signal(signal.SIGALRM, lambda *_: seen.append(True))


def receive(reader, batch, flags, size=96):
    payload = c.create_string_buffer(b"......", 6)
    control = c.create_string_buffer(size)
    p = c.addressof(payload)
    iov = (c.c_ulong * 4)(p, 1, p + 1, 3)
    message = (c.c_ulong * 8)(0, 0, c.addressof(iov), 2, c.addressof(control), size)
    if batch:
        result = lib.syscall(299, reader.fileno(), message, 1, flags, None)
        assert result == 1, (result, c.get_errno(), list(message))
        n = message[7]
    else:
        n = lib.syscall(47, reader.fileno(), message, flags)
        assert n >= 0, (n, c.get_errno(), list(message))
    assert n <= 4 and payload.raw[n:] == b"." * (6 - n)
    assert message[5] <= size
    data = control.raw[:message[5]]
    records = []
    while data:
        length, level, kind = struct.unpack_from("=QII", data)
        assert 16 <= length <= len(data), (data, length)
        records.append((level, kind, data[16:length]))
        data = data[(length + 7) & ~7:]
    return payload.raw[:n], records, message[6]


def exercise(family, ip, mode, batch):
    with socket.socket(family) as server, socket.socket(family) as client:
        server.bind((ip, 0))
        server.listen()
        client.connect(server.getsockname())
        with server.accept()[0] as peer, peer.dup() as reader:
            peer.setsockopt(1, 35, 1)  # SO_TIMESTAMPNS
            peer.setsockopt(6, 36, 1)  # TCP_INQ
            peer.setsockopt(1, 20, struct.pack("ll", 1, 0))
            lowat = mode == "threshold"
            if lowat or mode == "caught":
                peer.setsockopt(1, socket.SO_RCVLOWAT, 4)
            client.sendall(b"ab")
            if mode == "closed":
                client.shutdown(socket.SHUT_WR)
                poller = select.poll()
                poller.register(reader, select.POLLRDHUP)
                assert poller.poll(500)
            worker = None

            def post():
                time.sleep(.04)
                if mode == "eof":
                    client.shutdown(socket.SHUT_WR)
                elif mode == "self":
                    peer.shutdown(socket.SHUT_RD)
                else:
                    client.sendall(b"cdxy")

            if mode not in ("caught", "closed"):
                worker = threading.Thread(target=post)
                worker.start()
            if mode == "caught":
                seen.clear()
                signal.setitimer(signal.ITIMER_REAL, .08)
            try:
                data, records, flags = receive(reader, batch, 0 if lowat else socket.MSG_WAITALL,
                                               16 if mode == "short" else 96)
            finally:
                signal.setitimer(signal.ITIMER_REAL, 0)
                if worker is not None:
                    worker.join()
            info = (family, mode, batch, data, records, flags)
            tail = mode in ("eof", "closed", "self", "caught")
            assert data == (b"ab" if tail else b"abcd"), info
            if mode == "short":
                assert flags == socket.MSG_CTRUNC and records == [(1, 35, b"")], info
            else:
                assert flags == 0 and len(records) == 2 and records[0][:2] == (1, 35), info
                sec, ns = struct.unpack("ll", records[0][2])
                assert sec > 0 and 0 <= ns < 10**9, info
                hint = 1 if mode in ("closed", "eof") else 0 if tail else 2
                assert records[1] == (6, 36, struct.pack("I", hint)), info
            if not tail:
                assert peer.recv(8) == b"xy", info
            elif mode == "caught":
                assert seen == [True], info
                try:
                    peer.recv(4, socket.MSG_DONTWAIT)
                except BlockingIOError as error:
                    assert error.errno == errno.EAGAIN
                else:
                    raise AssertionError(info)
            else:
                assert receive(peer, batch, 0) == (b"", [(6, 36, struct.pack("I", hint))], 0), info


for family, ip in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
    for batch in (False, True):
        if "signals" in sys.argv:
            exercise(family, ip, "caught", batch)
        else:
            for mode in ("more", "threshold", "short", "eof", "closed", "self"):
                exercise(family, ip, mode, batch)
print("stream controls passed")
