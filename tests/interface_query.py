"""The private point-to-point adapter appears consistently across guest APIs."""
import errno
import fcntl
import socket
import struct
from pathlib import Path


def lookup(sock, code, name, number, expected=None):
    arg = struct.pack("16sI20s", name, number, b"trailing data")
    try:
        reply = fcntl.ioctl(sock, code, arg)
    except OSError as error:
        assert expected == error.errno, error
        return None
    assert expected is None and reply[20:] == arg[20:]
    interface, index = struct.unpack_from("16sI", reply)
    return interface.partition(b"\0")[0], index


for name, index in (("lo", 1), ("eth0", 2)):
    assert socket.if_nametoindex(name) == index
    assert socket.if_indextoname(index) == name
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        alias = (name + ":test").encode()
        assert lookup(sock, 0x8910, b"previous", index) == (name.encode(), index)
        assert lookup(sock, 0x8933, alias, 99) == (alias, index)
        lookup(sock, 0x8933, b"eth00", 0, errno.ENODEV)
        lookup(sock, 0x8910, b"", 3, errno.ENODEV)
    folder = Path("/sys/class/net") / name
    assert int((folder / "ifindex").read_text()) == int((folder / "iflink").read_text()) == index
    assert int((folder / "mtu").read_text()) == 65537 - index
    assert int((folder / "type").read_text()) == (772 if name == "lo" else 65534)
    assert name + ":" in Path("/proc/net/dev").read_text()
    assert name in Path("/proc/net/igmp").read_text()

routes = {tuple(row.split()[:2]) for row in Path("/proc/net/route").read_text().splitlines()}
assert ("eth0", "00000000") in routes and ("eth0", "000200C0") in routes
if socket.has_ipv6:
    assert "20010db8000000000000000000000002 02 " in Path("/proc/net/if_inet6").read_text()
    assert "20010db8000000000000000000000000 40" in Path("/proc/net/ipv6_route").read_text()
    assert "eth0" in Path("/proc/net/igmp6").read_text()
    assert Path("/proc/net/dev_snmp6/eth0").read_text().splitlines()[0].split() == ["ifIndex", "2"]
print("interface queries passed")
