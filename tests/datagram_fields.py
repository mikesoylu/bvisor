"""Per-message IP metadata on loopback must never persist to the next send."""
import errno
import socket
import struct
import time


def invalid(sender, fields, code):
    try:
        sender.sendmsg([b"reject"], fields)
    except OSError as error:
        assert error.errno == code, (fields, error)
    else:
        raise AssertionError(fields)


def number(value):
    return struct.pack("=I", value)


def exercise(family, host, level):
    v4 = family == socket.AF_INET
    receive = (8, 12, 13) if v4 else (49, 51, 66)
    info, hops, traffic = (8, 2, 1) if v4 else (50, 52, 67)
    with socket.socket(family, socket.SOCK_DGRAM) as sender, socket.socket(family, socket.SOCK_DGRAM) as reader:
        sender.bind((host, 0))
        reader.bind((host, 0))
        sender.connect(reader.getsockname())
        reader.settimeout(2)
        for key in receive:
            reader.setsockopt(level, key, 1)
        sender.setsockopt(level, hops if v4 else 16, 61)
        sender.setsockopt(level, traffic, 4)
        ip = socket.inet_pton(family, host)
        packet_info = number(1) + ip + bytes(4) if v4 else ip + number(1)
        fields = [(level, info, packet_info), (level, hops, number(45)), (level, traffic, number(12))]
        assert sender.sendmsg([b"packet", b"-one"], fields) == 10
        assert sender.sendmsg([b"packet-two"], [(level, hops, number(40)), (level, hops, number(41))]) == 10
        assert sender.sendmsg([b"packet-end"], [(level, traffic, b"\x08" if v4 else number(8))]) == 10
        assert sender.send(b"defaults") == 8
        for payload, ttl, tos in ((b"packet-one", 45, 12), (b"packet-two", 41, 4),
                                  (b"packet-end", 61, 8), (b"defaults", 61, 4)):
            data, controls, flags, addr = reader.recvmsg(128, 128)
            assert data == payload and not flags and addr == sender.getsockname()
            values = {kind: value for proto, kind, value in controls if proto == level}
            assert values[hops] == number(ttl)
            assert values[traffic] == (bytes([tos]) if v4 else number(tos))
            assert values[info] == (number(1) + ip + ip if v4 else packet_info)
        bad = number(65000) + ip + bytes(4) if v4 else ip + number(65000)
        invalid(sender, [(level, info, bad)], errno.ENODEV)
        for key, value in [(info, packet_info[:-4]), (hops, b"x"), (hops, number(256)), (traffic, number(256))]:
            invalid(sender, [(level, key, value)], errno.EINVAL)
        if v4:
            invalid(sender, [(level, hops, number(0))], errno.EINVAL)


exercise(socket.AF_INET, "127.0.0.1", socket.IPPROTO_IP)
exercise(socket.AF_INET6, "::1", socket.IPPROTO_IPV6)

def timestamps(family, host):
    level = socket.SOL_SOCKET
    with socket.socket(family, socket.SOCK_DGRAM) as sender, socket.socket(family, socket.SOCK_DGRAM) as reader:
        reader.bind((host, 0))
        sender.connect(reader.getsockname())
        reader.settimeout(3)
        with reader.dup() as alias:
            # Linux supports both classic and explicit time64 selectors.
            # The time64 base toggle is visible in nanosecond mode too.
            modes = ((29, 1_000), (35, 1), (63, 1_000), (64, 1))
            for key, scale in modes:
                alias.setsockopt(level, key, 1)
                for option, _ in modes:
                    enabled = option == key or (option == 63 and key == 64)
                    assert reader.getsockopt(level, option) == enabled
                start = time.time_ns()
                sender.send(b"timestamp")
                end = time.time_ns()
                data, controls, flags, _ = alias.recvmsg(64, 128, socket.MSG_PEEK)
                assert not flags and data == b"timestamp"
                assert len(controls) == 1 and controls[0][:2] == (level, key)
                sec, part = struct.unpack("=QQ", controls[0][2])
                stamp = sec * 1_000_000_000 + part * scale
                assert start - scale <= stamp <= end + scale, (start, stamp, end)
                time.sleep(0.002)
                assert reader.recvmsg(64, 128)[1] == controls
                sender.send(b"truncate")
                assert reader.recvmsg(64, 1)[2] & socket.MSG_CTRUNC
            reader.setsockopt(level, 64, 0)
            sender.send(b"off")
            assert reader.recvmsg(64, 128)[1] == []
        reader.setsockopt(level, 40, 1)
        reader.setsockopt(level, socket.SO_RCVBUF, 1024)
        count = 32
        for i in range(count):
            sender.send(bytes([i]))
        accepted = 0
        reader.setblocking(False)
        while True:
            try:
                data, controls, _, _ = reader.recvmsg(8, 128)
            except BlockingIOError:
                break
            assert data == bytes([accepted]) and not controls
            accepted += 1
        assert 0 < accepted < count
        sender.send(b"next")
        data, controls, _, _ = reader.recvmsg(8, 128)
        assert data == b"next" and controls == [(level, 40, number(count - accepted))], (controls, accepted)
        reader.setsockopt(level, 40, 0)
        sender.send(b"end")
        assert not reader.recvmsg(8, 128)[1]


def software_timestamps(family, host):
    level = socket.SOL_SOCKET
    receive = 8 | 16  # SOF_TIMESTAMPING_RX_SOFTWARE | SOF_TIMESTAMPING_SOFTWARE
    with socket.socket(family, socket.SOCK_DGRAM) as sender, socket.socket(family, socket.SOCK_DGRAM) as reader:
        reader.bind((host, 0))
        sender.connect(reader.getsockname())
        with reader.dup() as alias:
            for selected, short, active in ((37, 0, 37), (65, 0, 65), (37, 64, 65), (65, 29, 37)):
                mode = receive if short == 0 else struct.pack("=II", receive, 0)
                alias.setsockopt(level, selected, mode)
                if short:
                    reader.setsockopt(level, short, 1)
                assert reader.getsockopt(level, 37) == receive
                assert reader.getsockopt(level, 65) == (receive if active == 65 else 0)
                assert struct.unpack("=II", alias.getsockopt(level, active, 8)) == (receive, 0)
                start = time.time_ns()
                sender.send(b"software time")
                end = time.time_ns()
                data, records, flags, _ = reader.recvmsg(32, 128, socket.MSG_PEEK)
                assert not flags and data == b"software time"
                assert alias.recvmsg(32, 128)[1] == records
                assert records[-1][:2] == (level, active)
                sec, ns, a, b, c, d = struct.unpack("=6Q", records[-1][2])
                assert start <= sec * 1_000_000_000 + ns <= end
                assert (a, b, c, d) == (0, 0, 0, 0)
                if short:
                    assert len(records) == 2 and records[0][:2] == (level, short)
                    assert struct.unpack("=QQ", records[0][2]) == (sec, ns // (1000 if short == 29 else 1))
                    alias.setsockopt(level, short, 0)
                else:
                    assert len(records) == 1
                reader.setsockopt(level, active, 0)
            sender.send(b"done")
            assert reader.recvmsg(32, 128)[1] == []


software_timestamps(socket.AF_INET, "127.0.0.1")
software_timestamps(socket.AF_INET6, "::1")
timestamps(socket.AF_INET, "127.0.0.1")
timestamps(socket.AF_INET6, "::1")

for family in (socket.AF_INET, socket.AF_INET6):
    with socket.socket(family) as stream:
        stream.setsockopt(socket.SOL_SOCKET, 29, 1)
        assert stream.getsockopt(socket.SOL_SOCKET, 29) == 1
        stream.setsockopt(socket.SOL_SOCKET, 29, 0)
        assert stream.getsockopt(socket.SOL_SOCKET, 29) == 0


def mapped_packets():
    # A dual-stack resolver can request both the IPv6 socket view and
    # the IPv4 wire fields on the same received message.
    local = "127.0.0.1"
    mapped = "::ffff:127.0.0.1"
    v4 = socket.inet_pton(socket.AF_INET, local)
    v6 = socket.inet_pton(socket.AF_INET6, mapped)
    level4 = socket.IPPROTO_IP
    level6 = socket.IPPROTO_IPV6
    for family in (socket.AF_INET, socket.AF_INET6):
        with socket.socket(family, 2) as sender, socket.socket(socket.AF_INET6, 2) as receiver:
            receiver.setsockopt(level6, socket.IPV6_V6ONLY, 0)
            receiver.bind(("::", 0))
            receiver.settimeout(2)
            for key in (8, 12, 13):
                receiver.setsockopt(level4, key, 1)
            for key in (49, 51, 66):
                receiver.setsockopt(level6, key, 1)
            host = local if family == socket.AF_INET else mapped
            sender.connect((host, receiver.getsockname()[1]))
            control = [(level4, 8, number(1) + v4 + bytes(4)), (level4, 2, number(43)), (level4, 1, number(8))]
            assert sender.sendmsg([b"dual"], control) == 4
            data, ancillary, flags, source = receiver.recvmsg(16, 256)
            assert data == b"dual" and not flags
            assert source[:2] == (mapped, sender.getsockname()[1])
            assert ancillary == [
                (level6, 50, v6 + number(1)),
                (level4, 8, number(1) + v4 + v4),
                (level4, 2, number(43)),
                (level4, 1, bytes([8])),
            ], ancillary
            invalid(sender, [(level4, 8, number(65000) + v4 + bytes(4))], errno.ENODEV)


mapped_packets()
print("Datagram controls passed")
