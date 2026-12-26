"""Exercise the guest UDP transport against a host-only echo service."""

import concurrent.futures
import socket

GUEST = r"""
import errno
import os
import select
import socket
import struct
import sys

family, port = map(int, sys.argv[1:3])
gateway, local, loopback = sys.argv[3:6]
target = (gateway, port)
def ether():
    rows = open("/proc/net/dev").read().splitlines()
    row, = [line.split()[1:] for line in rows if line.strip().startswith("eth0:")]
    return tuple(int(row[i]) for i in (0, 1, 8, 9))

before = ether()
with socket.socket(family, 2) as client, socket.socket(family, 2) as private:
    client.settimeout(2)
    private.bind((loopback, 0))
    client.bind((local, 0))
    source = client.getsockname()
    assert source[0] == local
    # The guest task sees an IP socket. Neither end of the internal
    # readiness channel is a Unix socket it can discover in procfs.
    inode = os.fstat(client.fileno()).st_ino
    table = "/proc/net/udp6" if family == 10 else "/proc/net/udp"
    row, = [r for r in open(table).read().splitlines()[1:] if int(r.split()[9]) == inode]
    assert int(row.split()[1].split(":")[-1], 16) == source[1]
    assert all(int(r.split()[6]) != inode for r in open("/proc/net/unix").read().splitlines()[1:])
    for i, data in enumerate((b"", b"dns", bytes(range(256)) * 8)):
        if i == 0:
            client.sendto(data, target)
        else:
            client.connect(target)
            with client.dup() as alias:
                level, field = (0, 8) if family == 2 else (41, 50)
                def fields(link):
                    index = struct.pack("=I", link)
                    addr = socket.inet_pton(family, local)
                    info = index + addr + bytes(4) if family == 2 else addr + index
                    return [(level, field, info)]
                for link, code in ((1, errno.ENETUNREACH), (65000, errno.ENODEV)):
                    try:
                        alias.sendmsg([b"wrong"], fields(link))
                    except OSError as error:
                        assert error.errno == code, error
                    else:
                        raise AssertionError("unexpected source interface")
                assert alias.sendmsg([data[:1], data[1:]], fields(2)) == len(data)
        ready = select.poll()
        ready.register(client, select.POLLIN)
        assert ready.poll(2000) == [(client.fileno(), select.POLLIN)]
        assert client.recv(len(data) + 1, socket.MSG_PEEK) == b"!" + data
        reply, sender = client.recvfrom(4096)
        assert reply == b"!" + data and sender[:2] == target
        assert not ready.poll(0)
    # The external worker receives plain UDP datagrams. No application
    # segment-size selector reaches its socket or changes the next send.
    assert client.sendmsg([b"abc", b"defg"], [(17, 103, struct.pack("H", 3))]) == 7
    for data in (b"abc", b"def", b"g"):
        reply, sender = client.recvfrom(16)
        assert reply == b"!" + data and sender[:2] == target
    assert client.send(b"he", socket.MSG_MORE) == 2
    assert client.send(b"ld") == 2
    assert client.recv(16) == b"!held"
    after = ether()
    assert all(a > b for a, b in zip(after, before)), (before, after)
    # Same-sandbox traffic must never leave over the external link.
    private.sendto(b"local", private.getsockname())
    assert private.recv(16) == b"local"
print("external UDP passed")
"""


def exercise(case):
    for family, host, gateway, local in ((2, "127.0.0.1", "192.0.2.1", "192.0.2.2"),
                                         (10, "::1", "2001:db8::1", "2001:db8::2")):
        if family == 10 and not socket.has_ipv6:
            continue
        with socket.socket(family, socket.SOCK_DGRAM) as service:
            service.bind((host, 0))
            service.settimeout(4)
            port = service.getsockname()[1]

            def echo():
                source = None
                for payload in (b"", b"dns", bytes(range(256)) * 8, b"abc", b"def", b"g", b"held"):
                    data, peer = service.recvfrom(4096)
                    assert data == payload and peer[0] == host
                    if source is None:
                        source = peer
                    assert peer == source
                    service.sendto(b"!" + payload, peer)

            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                server = pool.submit(echo)
                result = case.call("--network=sandbox", "--host-loopback", "--netlink-diag",
                                   "do", "python3", "-ISB", "-", str(family), str(port), gateway, local, host, stdin=GUEST)
                server.result(timeout=5)
                case.assertEqual(result, "external UDP passed\n")
