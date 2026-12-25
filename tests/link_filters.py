"""RTM_GETLINK dump filters in a private loopback or loopback + TUN namespace."""
import errno
import socket
import struct
import sys


def attr(key, value):
    if isinstance(value, int):
        value = struct.pack("=I", value)
    return struct.pack("=HH", 4 + len(value), key) + value + bytes(-len(value) % 4)


def attrs(data):
    result = {}
    while data:
        length, key = struct.unpack_from("=HH", data)
        assert 4 <= length <= len(data)
        result[key & 0x3fff] = data[4:length]
        data = data[(length + 3) & ~3:]
    return result


def dump(arguments, expected, filtered=False, error=0):
    sock.send(struct.pack("=IHHII16x", 32 + len(arguments), 18, 0x301, 7, 0) + arguments)
    items = []
    while True:
        packet = sock.recv(65536)
        while packet:
            size, kind, flags, seq, port = struct.unpack_from("=IHHII", packet)
            assert 16 <= size <= len(packet) and seq == 7 and port == sock.getsockname()[0]
            if kind == 3:
                assert flags == 2 and struct.unpack_from("=i", packet, 16)[0] == -error, packet
                assert items == expected, (items, expected)
                return
            assert kind == 16 and flags == (34 if filtered else 2), (kind, flags, arguments)
            fields = attrs(packet[32:size])
            name = fields[3][:-1].decode()
            items.append(name)
            assert 7 in fields and 23 in fields
            assert fields[31] == fields[32] == struct.pack("=I", 1)
            if name == "lo":
                assert 18 not in fields
            else:
                assert name == "eth0"
                info = attrs(fields[18])
                assert info[1] == b"tun\0"
                tun = attrs(info[2])
                assert tun[3] == b"\1" and all(tun[i] == b"\0" for i in (4, 5, 6, 7))
            packet = packet[(size + 3) & ~3:]


devices = ["eth0"] if sys.argv[1] == "sandbox" else []
links = ["lo"] + devices
with socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, 0) as sock:
    sock.settimeout(1)
    for strict in (0, 1):
        sock.setsockopt(270, 12, strict)
        for skip_stats in (0, 8):
            mask = attr(29, skip_stats)
            dump(mask, links)
            dump(mask + attr(10, 0), links)
            dump(mask + attr(10, 1), [])
            dump(mask + attr(10, 0xffffffff), links, True)
            for n, kind in ((18, b"tun\0"), (0x8012, b"tun")):
                info = attr(n, attr(1, kind))
                dump(mask + info, devices, True)
                dump(mask + info + attr(10, 0xffffffff), devices, True)
                dump(mask + info + attr(10, 1), [])
            dump(mask + attr(18, attr(1, b"unknown\0")), links)
            if strict:
                dump(mask + attr(3, b"lo\0"), [], error=errno.EINVAL)
                dump(mask + attr(18, b"x"), [], error=errno.ERANGE)
