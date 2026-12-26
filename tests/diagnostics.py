"""Check read-only netlink socket dumps in an isolated network namespace."""
import errno
import os
import select
import socket as s
import struct
import sys

guest = sys.argv[1:] != ["linux"]
sock = s.socket(16, s.SOCK_RAW, 4)
sock.bind((0, 0))
port, groups = sock.getsockname()
assert port == os.getpid() and groups == 0
assert sock.getsockopt(1, 39) == 16 and sock.getsockopt(1, 38) == 4
seq = 0


def inode(fd):
    return os.fstat(fd.fileno()).st_ino


def packet(body, kind=20, flags=769):
    global seq
    seq += 1
    return struct.pack("=IHHII", 16 + len(body), kind, flags, seq, 0) + body


def dump(request, error=None):
    assert sock.sendmsg([request[:16], request[16:]], [], 0, (0, 0)) == len(request)
    records = []
    while True:
        assert select.select([sock], [], [], 2)[0]
        data, peer = sock.recvfrom(65536)
        assert peer == (0, 0)
        while data:
            size, kind, flags, n, owner = struct.unpack_from('=IHHII', data)
            assert 16 <= size <= len(data) and n == seq and owner == port
            body = data[16:size]
            data = data[(size + 3) & ~3:]
            if error is not None:
                assert kind == 2 and struct.unpack_from('=i', body)[0] == -error, (kind, body)
                assert body[4:20] == request[:16] and not data and not records
                return
            assert flags & 2 and not flags & 16, (kind, flags, body)
            if kind == 3:
                assert not data and body == bytes(4)
                return records
            assert kind == 20
            records.append(body)


def inet(family, protocol, states, source=0, ext=0):
    return struct.pack("=BBBBI", family, protocol, ext, 0, states) + struct.pack("!H", source) + bytes(46)


def exact(body, ack=False):
    request = packet(body, flags=5 if ack else 1)
    assert sock.sendto(request, (0, 0)) == len(request)
    result = None
    while True:
        assert select.select([sock], [], [], 2)[0]
        data, peer = sock.recvfrom(65536)
        assert peer == (0, 0)
        while data:
            size, kind, flags, n, owner = struct.unpack_from("=IHHII", data)
            assert 16 <= size <= len(data) and n == seq and owner == port
            assert not flags & 2
            payload = data[16:size]
            data = data[(size + 3) & ~3:]
            if kind == 2:
                assert ack and result and payload == bytes(4) + request[:16] and not data, payload
                return result
            assert kind == 20 and result is None, (kind, payload)
            result = payload
            if not ack:
                assert not data
                return result


def tuple_query(family, proto, address, peer, extension=0):
    def packed(pair):
        return s.inet_pton(family, pair[0]).ljust(16, b'\0')
    # Linux's UDP diagnostic lookup takes the incoming datagram tuple.
    a, b = (peer, address) if proto == 17 else (address, peer)
    return (struct.pack("=BBBBI", family, proto, extension, 0, 0)
            + struct.pack("!HH", a[1], b[1]) + packed(a) + packed(b) + bytes(4) + b'\xff' * 8)


def local_query(number, show=0x55):
    return struct.pack("=B3xIIIQ", 1, 0, number, show, (1 << 64) - 1)


def check_exact(ep, row):
    if ep.family == s.AF_UNIX:
        assert struct.unpack_from("=I", row, 4)[0] == inode(ep)
        if guest:
            assert row[8:16] == b'\xff' * 8
    else:
        assert struct.unpack_from("=I", row, 68)[0] == inode(ep)
        assert struct.unpack_from("!H", row, 4)[0] == ep.getsockname()[1]
        if guest:
            assert row[44:52] == b'\xff' * 8


def memory(ep, data):
    info = struct.unpack('=9I', data)
    assert info[1] == ep.getsockopt(s.SOL_SOCKET, s.SO_RCVBUF)
    assert info[3] == ep.getsockopt(s.SOL_SOCKET, s.SO_SNDBUF)


def filtered(body, code):
    return packet(body + struct.pack("=HH", 4 + len(code), 1) + code)


def host(family, ip, bits):
    addr = s.inet_pton(family, ip)
    return struct.pack("=BBHBB2xi", 7, len(addr) + 12, len(addr) + 16, family, bits, -1) + addr


def local(states, show):
    return struct.pack("=B3xIIIQ", 1, states, 0, show, 0)


def attrs(data):
    result = {}
    while data:
        n, kind = struct.unpack_from("=HH", data)
        assert 4 <= n <= len(data) and kind not in result
        result[kind] = data[4:n]
        data = data[(n + 3) & ~3:]
    return result


def netlink(protocol, show=11):
    return struct.pack("=BBHIIQ", 16, protocol, 0, 0, show, 0)


with s.socket(16, s.SOCK_DGRAM, 0) as query:
    query.bind((0,0))
    query.setsockopt(1,7,16384)
    query.setsockopt(1,8,32768)
    for option in (3,4,5,10):
        query.setsockopt(270,option,1)
    for state in (7,1):
        if state == 1:
            query.connect((0,0))
        for protocol in (0,255):
            rows = dump(packet(netlink(protocol)))
            matches = [row for row in rows if struct.unpack_from('=I',row,16)[0]==inode(query)]
            row, = matches
            assert struct.unpack_from('=4B4I',row)==(16,2,0,state,query.getsockname()[0],0,0,inode(query))
            options = attrs(row[28:])
            assert struct.unpack("=I",options[4])==(46,)
            mem = struct.unpack("=9I",options[0])
            assert (mem[1],mem[3])==(query.getsockopt(1,8),query.getsockopt(1,7))
            if guest:
                assert row[20:28]==b"\xff"*8
                assert {struct.unpack_from('=I',r,16)[0] for r in rows}==(
                    {inode(sock),inode(query)} if protocol==255 else {inode(query)})
    if guest:
        query.send(struct.pack("=IHHII",32,18,0x301,99,0)+bytes(16))
        row, = dump(packet(netlink(0)))
        assert struct.unpack_from("=I",attrs(row[28:])[0])[0] > 0
        assert query.recv(8192)
        row, = dump(packet(netlink(0)))
        assert struct.unpack_from("=I",attrs(row[28:])[0])[0] == 0
        assert dump(packet(netlink(0,0)))[0] == row[:28]
        dump(packet(netlink(0)[:-1]),errno.EINVAL)
        dump(packet(netlink(0,16)),errno.EOPNOTSUPP)
        dump(packet(netlink(0),flags=1),errno.EOPNOTSUPP)
        dump(packet(netlink(0),kind=21),errno.EPERM)


for family, ip in ((s.AF_INET, '127.0.0.1'), (s.AF_INET6, '::1')):
    with s.socket(family) as tcp, s.socket(family, s.SOCK_DGRAM) as udp:
        tcp.bind((ip, 0))
        tcp.listen(17)
        udp.bind((ip, 0))
        for ep, proto, state in [(tcp, 6, 10), (udp, 17, 7)]:
            sport = ep.getsockname()[1]
            rows = dump(packet(inet(family, proto, 1 << state, sport)))
            assert len(rows) == 1, rows
            row = rows[0]
            assert row[0] == family and row[1] == state
            assert struct.unpack_from('!HH', row, 4) == (sport, 0)
            assert row[8:24] == s.inet_pton(family, ip).ljust(16, b'\0')
            assert struct.unpack_from('=II', row, 64) == (os.getuid(), inode(ep))
            if guest:
                assert row[44:52] == b'\xff' * 8 and len(row) == 72
            full, = dump(packet(inet(family, proto, 1 << state, sport, 0xff)))
            extra = attrs(full[72:])
            memory(ep, extra[7])
            assert len(extra[1]) == 16 and extra[5] == extra[8] == b'\0'
            if family == 10:
                assert extra[6] == b'\0' and extra[11] == bytes([ep.getsockopt(41, 26)])
            if guest:
                assert set(extra) <= {1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 16}, extra
            small, = dump(packet(inet(family, proto, 1 << state, sport, 0x40)))
            fields = attrs(small[72:])
            assert not {1, 2, 3, 4, 5, 6, 9, 16}.intersection(fields)
            memory(ep, fields[7])
            if proto == 6:
                info = extra[2]
                assert len(info) >= 248 and info[0] == state and struct.unpack_from('=I', info, 28)[0] == 17
                assert extra[4] == tcp.getsockopt(6, s.TCP_CONGESTION, 16).rstrip(b'\0') + b'\0'
                if guest:
                    if extra[4] in (b'reno\0', b'cubic\0'):
                        tcp.setsockopt(6, s.TCP_CONGESTION, extra[4])
                    try:
                        tcp.setsockopt(6, s.TCP_CONGESTION, b'not-supported')
                        raise AssertionError('accepted an unknown TCP algorithm')
                    except OSError as exc:
                        assert exc.errno == errno.ENOENT
                    assert extra[4] == tcp.getsockopt(6, s.TCP_CONGESTION, 16).rstrip(b'\0') + b'\0'
                assert struct.unpack_from('=II', row, 56) == (0, 17)
                assert not dump(packet(inet(family, proto, 2, sport)))
                source = host(family, ip, 25 if family == 2 else 127)
                match = struct.pack("=BBHHH", 11, 8, 12 + len(source), 0, sport)
                miss = struct.pack("=BBHHH", 11, 8, 12 + len(source), 0, sport % 65535 + 1)
                body = inet(family, proto, 1 << state)
                assert dump(filtered(body, match + source)) == rows
                assert not dump(filtered(body, miss + source))
                assert not dump(filtered(body, match + source[:-1] + b'\xff'))
                assert dump(filtered(body, struct.pack('=BBHI', 9, 8, 12, 0))) == rows
        with s.socket(family) as client:
            client.connect(tcp.getsockname())
            with tcp.accept()[0] as peer:
                client.sendall(b'data')
                rows = dump(packet(inet(family, 6, 2)))
                ports = {struct.unpack_from('!HH', row, 4) for row in rows}
                a, b = client.getsockname()[1], peer.getsockname()[1]
                assert {(a, b), (b, a)} <= ports
                connected, = dump(packet(inet(family, 6, 2, b, 2)))
                assert struct.unpack_from('=I', connected, 56)[0] == 4
                stats = attrs(connected[72:])
                assert stats[2][0] == 1 and struct.unpack_from('=Q', stats[2], 128)[0] >= 4
                assert 7 not in stats and 4 not in stats
                assert peer.recv(2) == b'da'
                remaining, = dump(packet(inet(family, 6, 2, b)))
                assert struct.unpack_from('=I', remaining, 56)[0] == 2
                assert peer.recv(2) == b'ta'
                client.shutdown(s.SHUT_WR)
                assert peer.recv(1) == b''
                peer.sendall(b'!')
                assert client.recv(1) == b'!'
                for port_number, state in ((a, 5), (b, 8)):
                    row, = dump(packet(inet(family, 6, 1 << state, port_number, 2)))
                    assert row[1] == attrs(row[72:])[2][0] == state
                    assert not dump(packet(inet(family, 6, 2, port_number)))

name = b'\0queue\0\xff\0'
with s.socket(1) as srv, s.socket(1) as client:
    srv.bind(name)
    srv.listen(5)
    client.connect(name)
    with s.socket(1) as waiting:
        waiting.connect(name)
        listening, = dump(packet(local(1 << 10, 0x7d)))
        details = attrs(listening[16:])
        assert struct.unpack('=II', details[3]) == (inode(client), inode(waiting))
        assert struct.unpack('=II', details[4]) == (2, 5)
        memory(srv, details[5])
        if guest:
            assert set(details) == {0, 3, 4, 5, 6, 7}
    with srv.accept()[0] as peer:
        srv.accept()[0].close()
        client.sendall(b'hello')
        rows = dump(packet(local(0xffffffff, 0x55)))
        sockets = {struct.unpack_from('=I', row, 4)[0]: attrs(row[16:]) for row in rows}
        assert sockets[inode(srv)][0] == sockets[inode(peer)][0] == name
        assert struct.unpack("=II", sockets[inode(srv)][4]) == (0, 5)
        assert struct.unpack("=I", sockets[inode(peer)][2])[0] == inode(client)
        assert struct.unpack("=II", sockets[inode(peer)][4])[0] == 5
        assert struct.unpack("=I", sockets[inode(client)][2])[0] == inode(peer)
        assert peer.recv(5) == b'hello'
        if guest:
            assert set(sockets) == {inode(srv), inode(client), inode(peer)}, sockets
            assert all(row[8:16] == b'\xff' * 8 and not row[3] for row in rows)
            simple = dump(packet(local(1 << 10, 0)))
            assert len(simple) == 1 and set(attrs(simple[0][16:])) == {6}

for family, ip, any_ip in ((2, "127.0.0.1", "0.0.0.0"), (10, "::1", "::")):
    with s.socket(family) as listener, s.socket(family) as client:
        listener.bind((any_ip, 0))
        listener.listen()
        address = (ip, listener.getsockname()[1])
        key = tuple_query(family, 6, address, (any_ip, 0), 2)
        row = exact(key, True)
        check_exact(listener, row)
        assert attrs(row[72:])[2][0] == 10
        client.connect(address)
        with listener.accept()[0] as conn:
            for ep in (client, conn):
                key = tuple_query(family, 6, ep.getsockname(), ep.getpeername(), 0x42)
                row = exact(key)
                check_exact(ep, row)
                assert row[1] == 1 and attrs(row[72:])[2][0] == 1
                memory(ep, attrs(row[72:])[7])
                dump(packet(key[:-8] + bytes(8), flags=1), errno.ENOENT)
    with s.socket(family, 2) as receiver, s.socket(family, 2) as sender:
        receiver.bind((ip, 0))
        sender.bind((ip, 0))
        key = tuple_query(family, 17, receiver.getsockname(), sender.getsockname(), 0x40)
        check_exact(receiver, exact(key))
        receiver.connect(sender.getsockname())
        row = exact(key, True)
        check_exact(receiver, row)
        memory(receiver, attrs(row[72:])[7])
        dump(packet(key[:-8] + bytes(8), flags=1), errno.ESTALE)
        miss = tuple_query(family, 17, receiver.getsockname(), (ip, 0))
        dump(packet(miss, flags=1), errno.ENOENT)

ep, mate = s.socketpair()
with ep, mate:
    key = local_query(inode(ep))
    check_exact(ep, exact(key, True))
    dump(packet(key[:-8] + bytes(8), flags=1), errno.ESTALE)
dump(packet(key, flags=1), errno.ENOENT)
dump(packet(local_query(0), flags=1), errno.EINVAL)

if guest:
    with s.socket(16, 2, 0) as route, s.socket(16, 2, 4) as other:
        route.bind((port, 1))
        assert route.getsockname() == (port, 1)
        for call, args, error in [(other.bind, ((port, 0),), errno.EADDRINUSE),
                                  (other.bind, ((0, 1),), errno.EOPNOTSUPP),
                                  (other.setsockopt, (270, 1, 1), errno.EOPNOTSUPP),
                                  (other.connect, ((1, 0),), errno.EPERM)]:
            try:
                call(*args)
                raise AssertionError(args)
            except OSError as exc:
                assert exc.errno == error, exc
        netlink = {int(row.split()[-1]): int(row.split()[1])
                   for row in open('/proc/net/netlink').read().splitlines()[1:]}
        assert netlink == {inode(route): 0, inode(sock): 4}
        assert not dump(packet(local(0xffffffff, 0x55)))
    body = inet(2, 6, 1024)
    dump(packet(body, kind=21), errno.EPERM)
    dump(packet(body, flags=1), errno.ENOENT)
    dump(packet(local_query(inode(sock)), flags=1), errno.ENOENT)
    dump(packet(body + bytes(4), flags=1), errno.EOPNOTSUPP)
    dump(packet(body[:16] + b'\1' + body[17:], flags=1), errno.EINVAL)
    dump(packet(body + b'\4\0\1\0'), errno.EOPNOTSUPP)
    for no in (0, 4, 7, 12, 24):
        dump(filtered(body, struct.pack('=BBHI', 11, 8, no, 0) * 2), errno.EINVAL)
    for code in (host(2, '127.0.0.1', 33), host(10, '::1', 129), b'\0\4\0\0' * 65):
        dump(filtered(body, code), errno.EINVAL)
    for op in (6, 10, 13, 255):
        dump(filtered(body, struct.pack('=BBHI', op, 8, 12, 0)), errno.EOPNOTSUPP)
    dump(packet(body[:-1]), errno.EINVAL)
    dump(packet(inet(2, 255, 1)), errno.EOPNOTSUPP)
    dump(packet(inet(18, 6, 1)), errno.EAFNOSUPPORT)
    dump(packet(local(1, 0x8000)), errno.EOPNOTSUPP)
    dump(packet(local(1, 2)), errno.EOPNOTSUPP)
    assert not dump(packet(local(0xffffffff, 0)))
