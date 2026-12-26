"""Per-message IP metadata on loopback must never persist to the next send."""
import errno
import socket
import struct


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
print("Datagram controls passed")
