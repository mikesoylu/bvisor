"""Compare Linux and bvisor io_uring error queue receives on private UDP."""
import ctypes as c
import errno
import socket
import struct
import sys
import threading
import time

if "Ring" not in globals():
    from uring import CQE32, SQE128, Ring, addr


def extended_errors(family, host, level, key, denied):
    q = Ring(8, CQE32 | SQE128)
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as udp:
            udp.bind((host, 0))
            udp.setsockopt(level, key, 1)
            with socket.socket(family, socket.SOCK_DGRAM) as gone:
                gone.bind((host, 0))
                destination = gone.getsockname()
            ip = socket.inet_pton(family, host)
            peer = struct.pack("H", family) + struct.pack("!H", destination[1])
            peer += bytes(4) + ip + bytes(4) if family == 10 else ip + bytes(8)
            body = b"unanswered"
            payload = c.create_string_buffer(32)
            vector = (c.c_ulong * 4)(addr(payload), 2, addr(payload) + 6, 3)
            hdr, name, control = map(c.create_string_buffer, (56, 40, 128))
            err = socket.MSG_ERRQUEUE
            immediate = err | socket.MSG_DONTWAIT

            def prepare(op, flags, capacity=128, selected=False):
                payload.raw = b"!" * 32
                name.raw, control.raw = b"!" * 40, b"!" * 128
                struct.pack_into("=QI4xQQQQI", hdr, 0, addr(name), 40, addr(vector), 1 if selected else 2,
                                 addr(control), capacity, 0x1122)
                q.push(op, 1, udp.fileno(), buf=addr(hdr if op == 10 else payload),
                       length=1 if op == 10 else 5, op_flags=flags, flags=32 if selected else 0,
                       buf_index=12 if selected else 0)

            def run(result, cflags=0):
                assert q.submit(1, 1) == 1
                got = q.pop()
                assert got == (1, result, cflags), (got, result, cflags)

            for op in (27, 10):
                prepare(op, immediate)
                run(-errno.EOPNOTSUPP if denied else -errno.EAGAIN)
                assert struct.unpack_from("=I", hdr, 48) == (0x1122,)
            if denied:
                return
            # Compare the ordinary recvmsg ABI with the same socket's
            # completions. Each request consumes exactly one error.
            udp.sendto(body, destination)
            expected, records, flags, target = udp.recvmsg(32, 128, err)
            assert (expected, flags, target) == (body, err, destination)
            (actual_level, actual_key, extended), = records
            assert (actual_level, actual_key) == (level, key)
            assert struct.unpack_from("=I", extended)[0] == errno.ECONNREFUSED
            n = 16 + len(extended)
            assert len(extended) == 16 + len(peer)
            for cap in (0, 1, 15, 16, 17, n - 1, n, n + 1, 128):
                udp.sendto(body, destination)
                prepare(10, immediate | socket.MSG_TRUNC, cap)
                run(5)
                assert payload.raw[:9] == b"un!!!!ans"
                assert name.raw == peer.ljust(40, b"!")
                assert struct.unpack_from("=I", hdr, 8)[0] == len(peer)
                used = 0 if cap < 16 else min(cap, socket.CMSG_SPACE(len(extended)))
                length = min(n, cap) if used else 0
                want = (struct.pack("=QII", length, level, key) + extended)[:length]
                out = err | socket.MSG_TRUNC | (socket.MSG_CTRUNC if cap < n else 0)
                assert struct.unpack_from("=QI", hdr, 40) == (used, out), (family, cap, hdr.raw)
                assert control.raw == want.ljust(128, b"!"), (family, cap, control.raw, want)

            udp.sendto(body, destination)
            prepare(27, immediate | socket.MSG_TRUNC)
            run(5)
            assert payload.raw == body[:5].ljust(32, b"!")
            prepare(27, immediate)
            run(-errno.EAGAIN)
            q.push(31, 1, 1, 50, addr(payload), 8, buf_index=12)
            run(0)
            prepare(10, immediate, selected=True)
            run(-errno.EAGAIN)
            udp.sendto(body, destination)
            prepare(10, immediate, selected=True)
            run(2, 1 | 50 << 16)
            assert payload.raw == body[:2].ljust(32, b"!")

            def delayed(op, ordinary):
                prepare(op, err)
                completed = []
                waiter = threading.Thread(target=lambda: completed.append(q.submit(1, 1)), daemon=True)
                waiter.start()
                deadline = time.monotonic() + 2
                while q.read(q.sq[0]) != q.read(q.sq[1]) and time.monotonic() < deadline:
                    time.sleep(.001)
                assert q.read(q.sq[0]) == q.read(q.sq[1])
                time.sleep(.02)
                assert waiter.is_alive() and not completed
                if ordinary:
                    udp.sendto(b"ordinary", udp.getsockname())
                else:
                    udp.sendto(body, destination)
                waiter.join(3)
                assert completed == [1], completed
                got = q.pop()
                if ordinary:
                    # Linux 6.12 clears POLLIN but keeps POLLRDNORM.
                    # A wake on a normal packet must never consume it.
                    assert got == (1, -errno.EAGAIN, 0), got
                    assert udp.recv(32, socket.MSG_DONTWAIT) == b"ordinary"
                else:
                    assert got == (1, 5, 0), got
                    assert payload.raw[:2] == body[:2]

            for op in (27, 10):
                delayed(op, False)
                delayed(op, True)
    finally:
        q.close()


for args in ((2, "127.0.0.1", 0, 11), (10, "::1", 41, 25)):
    extended_errors(*args, sys.argv[1:] == ["host"])
print("udp errors")
