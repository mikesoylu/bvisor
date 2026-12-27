"""Private TCP timestamp delivery across queued, aliased and blocked reads."""
import os
import socket
import struct
import threading
import time


def read_time(message, payload):
    data, controls, flags, peer = message
    assert data == payload and peer is None and not flags, message
    assert controls and controls[0][:2] == (1, 29), controls
    seconds, micros = struct.unpack("=qq", controls[0][2])
    assert 0 < seconds and 0 <= micros < 1000000
    return seconds * 1000000 + micros


def clock():
    return time.time_ns() // 1000


for family, ip in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
    with socket.socket(family) as listener, socket.socket(family) as client:
        listener.setsockopt(1, 29, 1)
        listener.bind((ip, 0))
        listener.listen()
        client.connect(listener.getsockname())
        listener.setsockopt(1, 29, 0)
        start = clock()
        assert client.sendmsg([b"abc", b"def"]) == 6
        sent = clock()
        with listener.accept()[0] as server, server.dup() as alias:
            assert server.getsockopt(1, 29) == 1
            assert client.getsockopt(1, 29) == 0
            first = read_time(server.recvmsg(6, 128, socket.MSG_PEEK), b"abcdef")
            assert start <= first <= sent, (start, first, sent)
            assert read_time(alias.recvmsg(1, 128), b"a") == first
            for size in (0, 8, 16, 21, 31):
                body, _, flags, _ = server.recvmsg(2, size, socket.MSG_PEEK)
                assert body == b"bc" and flags == socket.MSG_CTRUNC, (size, flags)
            alias.setsockopt(6, 36, 1)
            peek = server.recvmsg(2, 56, socket.MSG_PEEK)
            assert read_time(peek, b"bc") == first
            assert peek[1][1] == (6, 36, struct.pack("=I", 5)), peek
            part = server.recvmsg(2, 56)
            assert read_time(part, b"bc") == first
            assert part[1][1] == (6, 36, struct.pack("=I", 3)), part
            alias.setsockopt(6, 36, 0)
            assert read_time(server.recvmsg(3, 32), b"def") == first
            alias.setsockopt(1, 29, 0)
            client.sendall(b"off")
            assert server.recvmsg(3, 128) == (b"off", [], 0, None)
            alias.setsockopt(1, 29, 1)
            start = clock()
            def post():
                time.sleep(.025)
                assert client.sendmsg([b"wake"]) == 4
            worker = threading.Thread(target=post)
            worker.start()
            stamp = read_time(server.recvmsg(4, 64), b"wake")
            worker.join()
            assert start <= stamp <= clock() and first < stamp
            assert os.write(client.fileno(), b"ok") == 2
            when = read_time(server.recvmsg(2, 64, socket.MSG_PEEK), b"ok")
            assert read_time(alias.recvmsg(2, 64), b"ok") == when
            alias.setsockopt(1, 29, 0)
            alias.setsockopt(6, 36, 1)
            client.sendall(b"inq")
            assert server.recvmsg(3, 0) == (b"inq", [], socket.MSG_CTRUNC, None)
            alias.setsockopt(6, 36, 0)
            client.shutdown(socket.SHUT_WR)
            assert server.recvmsg(1, 128) == (b"", [], 0, None)

    for selector in (35, 63, 64, 37, 65):
        with socket.socket(family) as listener, socket.socket(family) as client:
            setting = 24 if selector in (37, 65) else 1
            listener.setsockopt(1, selector, setting)
            listener.bind((ip, 0))
            listener.listen()
            client.connect(listener.getsockname())
            listener.setsockopt(1, selector, 0)
            with listener.accept()[0] as server:
                assert server.getsockopt(1, selector) == setting
                assert client.sendmsg([b"time"]) == 4
                peek = server.recvmsg(4, 96, socket.MSG_PEEK)
                assert server.recvmsg(4, 96) == peek
                assert peek[0] == b"time" and peek[2:] == (0, None)
                (record,) = peek[1]
                assert record[:2] == (1, selector)
                sec, fraction = struct.unpack_from("=qq", record[2])
                assert sec > 0 and 0 <= fraction < (10**6 if selector == 63 else 10**9)
                assert record[2][16:] == bytes(32 if setting == 24 else 0)
                server.setsockopt(1, 29, 1)
                server.setsockopt(1, 65, 24)
                server.setsockopt(6, 36, 1)
                assert client.sendmsg([b"both"]) == 4
                for size in (32, 48, 80, 96, 115):
                    assert server.recvmsg(4, size, socket.MSG_PEEK)[2] == socket.MSG_CTRUNC
                data, records, flags, _ = server.recvmsg(4, 120)
                assert data == b"both" and flags == 0
                assert [(l, k) for l, k, _ in records] == [(1, 63), (1, 65), (6, 36)], records
                basic, soft, inq = [r[2] for r in records]
                sec, ns = struct.unpack_from("=qq", soft)
                assert soft[16:] == bytes(32) and inq == bytes(4)
                assert struct.unpack("=qq", basic) == (sec, ns // 1000)
print("TCP timestamps passed")
