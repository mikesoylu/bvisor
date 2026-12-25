"""RTM_GETNETCONF dump and single-interface ABI in a private network."""
import errno
from pathlib import Path
import socket
import struct
import sys


def query(family, index=None, *, dump=False, extra=b"", error=0, padded=True):
    body = bytes([family]) + (bytes(3) if padded else b"")
    if index is not None:
        body += struct.pack("=HHi", 8, 1, index)
    body += extra
    sock.send(struct.pack("=IHHII", 16 + len(body), 82, 0x301 if dump else 1, 77, 0) + body)
    rows = {}
    while True:
        packet = sock.recv(65536)
        while packet:
            n, kind, flags, seq, pid = struct.unpack_from("=IHHII", packet)
            assert 16 <= n <= len(packet) and seq == 77 and pid == sock.getsockname()[0]
            if kind != 80:
                assert kind == (3 if dump else 2) and (error or dump), (kind, flags, packet)
                assert struct.unpack_from("=i", packet, 16)[0] == -error, packet
                assert not error or not rows
                return rows
            assert flags == (2 if dump else 0) and not error
            af = packet[16]
            attributes = {k: v for l, k, v in struct.iter_unpack("=HHi", packet[20:n]) if l == 8}
            key = (af, attributes.pop(1))
            assert key not in rows and (not family or family == af)
            rows[key] = attributes
            if not dump:
                return rows
            packet = packet[(n + 3) & ~3:]


links = {1: "lo", -1: "all", -2: "default"}
if sys.argv[1] == "sandbox":
    links[2] = "eth0"
expected = {}
for family, version in ((2, 4), (10, 6)):
    files = {2: "forwarding", 4: "mc_forwarding", 6: "ignore_routes_with_linkdown"}
    if family == 2:
        files.update({3: "rp_filter", 5: "proxy_arp", 8: "bc_forwarding"})
    else:
        files[5] = "proxy_ndp"
    for index, name in links.items():
        path = Path(f"/proc/sys/net/ipv{version}/conf/{name}")
        expected[family, index] = {k: int((path / v).read_text()) for k, v in files.items()}
with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0) as sock:
    sock.settimeout(2)
    for strict in (0, 1):
        sock.setsockopt(270, 12, strict)
        assert query(0, dump=True) == expected
        query(0, 1, error=errno.EOPNOTSUPP)
        for family, missing in ((2, errno.ENODEV), (10, errno.EINVAL)):
            family_rows = {k: v for k, v in expected.items() if k[0] == family}
            assert query(family, dump=True) == family_rows
            for index in links:
                key = (family, index)
                assert query(family, index) == {key: expected[key]}
            query(family, error=errno.EINVAL)
            for index in (0, 99):
                query(family, index, error=missing)
            if strict:
                query(family, dump=True, padded=False, error=errno.EINVAL)
                query(family, 1, dump=True, error=errno.EINVAL)
                query(family, 1, extra=struct.pack("=HHI", 8, 2, 0), error=errno.EINVAL)
            else:
                assert query(family, 1, dump=True) == family_rows
