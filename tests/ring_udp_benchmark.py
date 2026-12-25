"""UDP receive guest for latency.py --udp. Also runs directly on Linux."""
import ctypes as c
import errno
import json
import socket
import struct
import time

if "Ring" not in globals():
    from uring import Ring, addr


def measure(q, sock, op, count, slot, multi):
    # A fresh datagram per slot. Only the receive enter call is timed.
    # Setup, sending, replenishing the group and checking results are outside.
    header = 56 if multi else 0
    target = c.create_string_buffer(slot * count)
    names = c.create_string_buffer(16 * count)
    records = c.create_string_buffer(24 * count)
    iov = c.create_string_buffer(16 * count)
    msg = c.create_string_buffer(56 * count)
    for i in range(count):
        struct.pack_into("=QQ", iov, i*16, addr(target) + i*slot, slot)
        struct.pack_into("=QI4xQQQQI4x", msg, i*56, addr(names) + i*16, 16, addr(iov) + i*16,
                         int(not multi), addr(records) + i*24, 24, 0)
    name = struct.pack("=H", 2) + struct.pack("!H", sock.getsockname()[1]) + socket.inet_aton("127.0.0.1") + bytes(8)
    record = struct.pack("=QIII", 20, 0, 2, 51)
    loops = 256
    elapsed = 0
    for iteration in range(-16, loops):
        packets = [struct.pack("=ii", iteration, i) + bytes(56) for i in range(count)]
        for packet in packets:
            assert sock.send(packet) == len(packet)
        if multi:
            q.push(31, 2, count, buf=addr(target), length=slot, buf_index=19)
            assert q.submit(1, 1) == 1 and q.pop() == (2, 0, 0)
            q.push(10, 3, sock.fileno(), buf=addr(msg), length=1, ioprio=2, flags=32,
                   op_flags=socket.MSG_DONTWAIT, buf_index=19)
        else:
            for i in range(count):
                buf = addr(msg) + i*56 if op == 10 else addr(target) + i*slot
                q.push(op, i, sock.fileno(), buf=buf, length=1 if op == 10 else slot, op_flags=socket.MSG_DONTWAIT)
        submitted, expected = (1, count + 1) if multi else (count, count)
        start = time.perf_counter_ns()
        n = q.submit(submitted, expected)
        delta = time.perf_counter_ns() - start
        if iteration >= 0:
            elapsed += delta
        assert n == submitted
        for i, packet in enumerate(packets):
            pos = i * slot
            got = q.pop()
            want = (3, header + 64, i << 16 | 3) if multi else (i, 64, 0)
            assert got == want, (got, want)
            assert target[pos+header:pos+header+64] == packet
            if multi:
                assert struct.unpack_from("=4I", target, pos) == (16, 24, 64, 0)
                assert target[pos+16:pos+32] == name and target[pos+32:pos+52] == record
            elif op == 10:
                assert names[i*16:i*16+16] == name and records[i*24:i*24+20] == record
                assert struct.unpack_from("=QI", msg, 56*i+40) == (24, 0)
        if multi:
            assert q.pop() == (3, -errno.ENOBUFS, 0)
        assert q.read(q.cq[0]) == q.read(q.cq[1])
    return elapsed / (loops * count * 1000)


def run():
    q = Ring(16)
    try:
        with socket.socket(2, 2) as sock:
            sock.bind(("127.0.0.1", 0))
            sock.connect(sock.getsockname())
            buf = c.create_string_buffer(64)
            sock.send(b"test")
            q.push(27, 1, sock.fileno(), buf=addr(buf), length=64, op_flags=socket.MSG_DONTWAIT)
            assert q.submit(1, 1) == 1
            got = q.pop()
            if got in [(1, -e, 0) for e in (errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP)]:
                return {"error": "UDP RECV returned " + errno.errorcode[-got[1]]}
            assert got == (1, 4, 0) and buf[:4] == b"test"
            sock.setsockopt(0, 12, 1)  # IP_RECVTTL
            sock.setsockopt(0, 2, 51)
            samples = {}
            for slot in (128, 65536):
                for label, op, count in [("recv", 27, 8), ("msg", 10, 1), ("msg", 10, 8), ("multi", 10, 8)]:
                    samples[f"{label}_{slot}_x{count}"] = measure(q, sock, op, count, slot, label == "multi")
            return samples
    finally:
        q.close()


if __name__ == "__main__":
    print(json.dumps(run()))
