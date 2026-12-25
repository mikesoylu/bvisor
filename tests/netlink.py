"""Run inside a loopback-only guest with --netlink-route."""
import errno
import fcntl
import os
import select
import socket
import struct
import threading
import time


def query(kind, flags=0x301, body=bytes(16), seq=77):
    return struct.pack("=IHHII", 16 + len(body), kind, flags, seq, 0) + body


def headers(packet):
    entries = []
    while packet:
        size, kind, flags, seq, dest = struct.unpack_from("=IHHII", packet)
        assert 16 <= size <= len(packet) and seq == 77 and dest == port, (size, kind, flags, seq, dest)
        entries.append((kind, packet[16:size]))
        packet = packet[(size + 3) & ~3:]
    return entries


def attributes(packet):
    result = {}
    while packet:
        size, kind = struct.unpack_from("=HH", packet)
        assert 4 <= size <= len(packet) and kind not in result
        result[kind] = packet[4:size]
        packet = packet[(size + 3) & ~3:]
    return result


def expect(error, func, *args):
    try:
        func(*args)
    except OSError as exc:
        assert exc.errno == error, (error, exc)
    else:
        raise AssertionError((error, func, args))


def new(kind=socket.SOCK_RAW):
    return socket.socket(socket.AF_NETLINK, kind | socket.SOCK_NONBLOCK, 0)


assert socket.if_nameindex() == [(1, "lo")]
s = new()
assert not os.get_inheritable(s.fileno()) and fcntl.fcntl(s, fcntl.F_GETFL) & os.O_NONBLOCK
assert s.getsockopt(1, 39) == 16 and s.getsockopt(1, 3) == socket.SOCK_RAW and s.getsockopt(1, 38) == 0
assert s.getsockname() == (0, 0)
s.bind((0, 0))
port, groups = s.getsockname()
assert port == os.getpid() and not groups
s.connect((0, 0))
assert s.getpeername() == (0, 0)
t = new(socket.SOCK_DGRAM)
expect(errno.EADDRINUSE, t.bind, (port, 0))
# Membership is shared by aliases and scoped to this virtual socket.
expect(errno.EOPNOTSUPP, t.bind, (0, 2))
assert t.getsockname() == (0, 0) and not t.getsockopt(270, 9, 8)
t.bind((0, 0x51))
tport, groups = t.getsockname()
assert groups == 0x51
with t.dup() as alias:
    for group in (9, 11, 11):
        alias.setsockopt(270, 1, group)
    assert t.getsockname() == (tport, 0x551)
    assert struct.unpack("=Q", t.getsockopt(270, 9, 8))[0] == 0x551
    for group in (1, 5, 7, 9, 11, 11):
        alias.setsockopt(270, 2, group)
    assert t.getsockname() == (tport, 0)
    assert t.getsockopt(270, 9, 8) == bytes(8)
    expect(errno.EINVAL, t.setsockopt, 270, 1, 0)
    expect(errno.EOPNOTSUPP, t.setsockopt, 270, 1, 8)
    expect(errno.ENOPROTOOPT, t.setsockopt, 270, 8, 1)
    expect(errno.ENOPROTOOPT, t.getsockopt, 270, 8)
    for opt in (3, 4, 5, 10, 11, 12):
        assert t.getsockopt(270, opt) == 0
        alias.setsockopt(270, opt, -1)
        assert t.getsockopt(270, opt) == 1 and s.getsockopt(270, opt) == 0
        expect(errno.EINVAL, t.getsockopt, 270, opt, 3)
        alias.setsockopt(270, opt, b"abc")
        assert t.getsockopt(270, opt) == 0
expect(errno.EPERM, t.connect, (0, 1))
assert t.getsockname()[0] not in (port, 0)
expect(errno.EPERM, t.sendto, query(22), (0, 1))
expect(errno.EPERM, t.sendto, query(22), (port, 0))
expect(errno.EINVAL, s.send, b"bad")
expect(errno.EMSGSIZE, s.send, bytes(8193))
expect(errno.EAGAIN, s.recv, 1024)
expect(errno.EAGAIN, s.recvmsg, 1024)

# The duplicate must retain its port ID and the kernel poll queue.
d = s.dup()
s.close()
msg = query(18)
assert d.sendmsg([msg[:3], msg[3:]]) == len(msg)
assert select.select([d], [], [], 1)[0] == [d]
preview, anc, flags, sender = d.recvmsg(11, 0, socket.MSG_PEEK)
assert len(preview) == 11 and not anc and flags & socket.MSG_TRUNC and sender == (0, 0)
left, right = bytearray(19), bytearray(4096)
size, anc, flags, sender = d.recvmsg_into([left, right])
assert sender == (0, 0) and not flags and not anc
result = headers((left + right)[:size])
assert [kind for kind, _ in result] == [16, 3] and b"lo\0" in result[0][1]
assert not select.select([d], [], [], 0)[0]

# A second query must observe new traffic on this guest's own loopback.
attrs = attributes(result[0][1][16:])
before = struct.unpack("=25Q", attrs[23])
assert struct.unpack("=24I", attrs[7]) == tuple(n & 0xffffffff for n in before[:24])
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
    udp.settimeout(1)
    udp.bind(("127.0.0.1", 0))
    udp.sendto(b"guest-only", udp.getsockname())
    assert udp.recv(128) == b"guest-only"
for flags, index, mask in [(1, 1, 1), (0x301, 0, 1), (0x301, 0, 31)]:
    d.send(query(94, flags, struct.pack("=III", 0, index, mask)))
    rows = headers(d.recv(8192))
    assert [kind for kind, _ in rows] == ([92] if index else [92, 3]), rows
    stats = rows[0][1]
    assert struct.unpack_from("=III", stats) == (0, 1, mask)
    after = struct.unpack("=25Q", attributes(stats[12:])[1])
    assert after[0] > before[0] and after[1] > before[1]
    assert after[2] >= before[2] + 10 and after[3] >= before[3] + 10
    with open("/proc/net/dev") as f:
        counters = next(line.split()[1:] for line in f if line.strip().startswith("lo:"))
    assert tuple(int(counters[i]) for i in (1, 9, 0, 8)) == after[:4]
for mask in [0, 8]:
    d.send(query(18, body=bytes(16) + struct.pack("=HHI", 8, 29, mask)))
    attrs = attributes(headers(d.recv(4096))[0][1][16:])
    assert 7 in attrs and 23 in attrs
    assert struct.unpack("=25Q", attrs[23]) == after
d.send(query(30, body=bytes(12)))
assert headers(d.recv(4096)) == [(3, bytes(4))]
d.send(query(34, body=bytes(12)))
rules = headers(d.recv(4096))
assert rules[-1] == (3, bytes(4))
assert [(kind, body[0], body[4]) for kind, body in rules[:-1]] == [
    (32, 2, 255), (32, 2, 254), (32, 2, 253), (32, 10, 255), (32, 10, 254)]
msg = query(22)
assert d.sendto(msg, (0, 0)) == len(msg)
answer, sender = d.recvfrom(65536)
assert sender == (0, 0)
result = headers(answer)
assert result[0][0] == 20 and result[0][1][0] == 2 and socket.inet_aton("127.0.0.1") in result[0][1]
assert result[-1] == (3, bytes(4))
d.send(query(26, body=bytes(12)))
assert 24 in [kind for kind, _ in headers(d.recv(8192))]
for flags in (1, 0x101, 0x201, 0x301):
    d.send(query(22, flags, b"\x02"))
    addr, done = headers(d.recv(8192))
    assert addr[0] == 20 and addr[1][0] == 2 and done == (3, bytes(4))
    assert attributes(addr[1][8:])[3] == b"lo\0"
for flags in (0x101, 0x201):
    d.send(query(26, flags, b"\x02"))
    assert [k for k, _ in headers(d.recv(8192))] == [24,24,3]


def lookup(address, family=2, fib=False, device=0):
    raw = socket.inet_pton(socket.AF_INET if ":" not in address else socket.AF_INET6, address)
    body = struct.pack("=BB6xIHH", family, 8*len(raw), 0x2000 if fib else 0, 4+len(raw), 1) + raw
    if device:
        body += struct.pack("=HHI", 8, 4, device)
    d.send(query(26, 1, body))
    one, = headers(d.recv(8192))
    return one


for fib, width, dest in [(False,32,"127.2.3.4"),(True,8,"127.0.0.0"),(True,32,"127.0.0.1")]:
    kind, row = lookup("127.2.3.4" if width == 8 or not fib else dest, fib=fib, device=1)
    assert kind == 24 and row[1] == width and row[4] == 255
    assert bool(struct.unpack_from("=I", row, 8)[0] & 0x200) == (not fib)
    attrs = attributes(row[12:])
    assert attrs[1] == socket.inet_aton(dest) and attrs[7] == socket.inet_aton("127.0.0.1")
    assert struct.unpack("=I",attrs[4]) == (1,)
for case,code in [(lookup("127.0.0.1",device=7),errno.ENODEV), (lookup("::1"),errno.EINVAL),
                  (lookup("127.0.0.1",family=10),errno.EINVAL), (lookup("127.0.0.1",family=7),errno.EOPNOTSUPP),
                  (lookup("198.51.100.1"),errno.ENETUNREACH), (lookup("::ffff:127.0.0.1",family=10),errno.ENETUNREACH)]:
    assert case[0] == 2 and struct.unpack_from("=i", case[1])[0] == -code,case

for req, code in [(query(16, 5), errno.EPERM), (query(18, 1), errno.EINVAL),
                  (query(28, 5), errno.EPERM), (query(32, 5), errno.EPERM), (query(95, 5), errno.EPERM),
                  (query(94, 1, struct.pack("=III", 0, 1, 0)), errno.EINVAL),
                  (query(94, 1, struct.pack("=III", 0, 1, 2)), errno.EOPNOTSUPP),
                  (query(94, 1, struct.pack("=III", 0, 81, 1)), errno.ENODEV),
                  (query(94, 0x301, bytes(11)), errno.EINVAL),
                  (query(18, body=bytes(16) + struct.pack("=HHI", 7, 29, 8)), errno.EINVAL),
                  (query(18, 1, struct.pack("=IIQ", 0, 81, 0)), errno.ENODEV),
                  (query(18, 1, bytes(16) + bytes(4)), errno.EINVAL)]:
    d.send(req)
    packet = headers(d.recv(128))
    assert len(packet) == 1 and packet[0][0] == 2 and struct.unpack_from("i", packet[0][1])[0] == -code, packet

# Strict dumps use NLMSG_DONE for failures and mark filtered replies.
d.setsockopt(270,12,1)
assert d.getsockopt(270,12) == 1 and t.getsockopt(270,12)==0
for cmd,body,error,flags in [
        (22,b"\2",errno.EINVAL,2), (22,struct.pack("=II",2,17),errno.ENODEV,34),
        (22,struct.pack("=II",2,1),0,34), (18,bytes(4),errno.EINVAL,2),
        (18,struct.pack("=IIQ",0,1,0),errno.EINVAL,2), (26,b"\2",errno.EINVAL,2),
        (26,struct.pack("=IIIHHI",2,0,0,8,4,1),0,34),
        (26,struct.pack("=IIIHHI",2,0,0,8,4,17),errno.ENODEV,2),
        (26,struct.pack("=IIIHHI",2,0,0,8,15,123456),errno.ENOENT,34),
        (26,struct.pack("=III",2,0,512),0,34),
        (26,struct.pack("=IIIHHI",2,0,0,8,5,0),errno.EINVAL,2),
        (34,bytes(1),errno.EINVAL,2), (30,bytes(1),errno.EINVAL,2)]:
    d.send(query(cmd,body=body))
    packet = d.recv(8192)
    assert struct.unpack_from("=H",packet,-14)==(flags,)
    rows = headers(packet)
    assert rows[-1]==(3,struct.pack("=i",-error)),(cmd,rows)
    if error or (cmd==26 and len(body)==12):
        assert len(rows)==1
    else:
        assert len(rows)==(3 if cmd==26 else 2)
        assert struct.unpack_from("=H",packet,6)==(34,)
for protocol,kind,expected in ((2,2,2),(2,1,0),(4,0,0)):
    d.send(query(26,body=struct.pack("=B4xBxB4x",2,protocol,kind)))
    rows = headers(d.recv(8192))
    assert rows[-1]==(3,bytes(4)) and len(rows)==expected+1
d.setsockopt(270,11,1)
d.send(query(18,body=b"\0"))
packet = d.recv(8192)
assert struct.unpack_from("=H",packet,6)==(514,)
((kind,body),) = headers(packet)
assert kind==3 and struct.unpack_from("=i",body)[0]==-errno.EINVAL and attributes(body[4:])[1].endswith(b"\0")
d.send(query(26,1,bytes(12)+struct.pack("=HHI",8,1,0)))
((kind,body),) = headers(d.recv(8192))
assert kind==2 and struct.unpack_from("=i",body)[0]==-errno.EINVAL
d.setsockopt(270,12,0)
d.setsockopt(270,11,0)

# A blocking read cannot stall another thread's send or supervisor timers.
d.setblocking(True)
d.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, struct.pack("ll", 0, 35000))
start = time.monotonic()
expect(errno.EAGAIN, d.recvmsg, 4096)
assert time.monotonic() - start >= 0.02
d.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, struct.pack("ll", 1, 0))
pending = []


def receive():
    pending.append(d.recvmsg(4096, 64))


worker = threading.Thread(target=receive)
worker.start()
time.sleep(.025)
assert worker.is_alive()
with d.dup() as alias:
    alias.setsockopt(270, 3, 1)
    alias.setsockopt(1, socket.SO_PASSCRED, 1)
d.send(query(18) + bytes(128))
worker.join(2)
assert len(pending) == 1 and pending[0][1:] == ([(270, 3, bytes(4)), (1, 2, bytes(12))], 0, (0, 0))
d.setsockopt(270, 3, 0)
d.setsockopt(1, socket.SO_PASSCRED, 0)
assert headers(pending[0][0])[0][0] == 16
# A batch produces a sequence of aligned messages with independent
# request IDs. Validate the entire batch before any packet is queued.
expect(errno.EINVAL, d.send, query(18) + query(18)[:-1])
expect(errno.EINVAL, d.send, query(18) + bytes(5) + b'x')
expect(errno.EMSGSIZE, d.send, query(18) * 17)
assert not select.select([d], [], [], 0)[0]
batch = query(18, seq=1) + query(16, 5, seq=2) + query(30, seq=3)
assert d.sendmsg([batch[:37], batch[37:]]) == len(batch)
result = []
packet = d.recv(16384)
while packet:
    size, kind, flags, seq, dest = struct.unpack_from("=IHHII", packet)
    assert 16 <= size <= len(packet) and dest == port
    result.append((kind, seq))
    packet = packet[(size + 3) & ~3:]
assert result == [(16, 1), (3, 1), (2, 2), (3, 3)], result
d.send(query(30) * 16)
assert headers(d.recv(4096)) == [(3, bytes(4))] * 16

# Check extended and capped error acknowledgements independently,
# including alignment after an unaligned original request.
denied = query(16, 5, b"X" * 7)
for cap, detail in [(0, 0), (1, 0), (0, 1), (1, 1)]:
    d.setsockopt(270, 10, cap)
    d.setsockopt(270, 11, detail)
    assert d.getsockopt(270, 10) == cap and d.getsockopt(270, 11) == detail
    d.send(denied)
    packet = d.recv(8192)
    assert struct.unpack_from("H", packet, 6)[0] == cap * 256 + detail * 512
    ((kind, error),) = headers(packet)
    assert kind == 2 and struct.unpack_from("i", error)[0] == -errno.EPERM
    copied = denied[:16] if cap else denied
    assert error[4:4 + len(copied)] == copied
    attrs = attributes(error[4 + ((len(copied) + 3) & ~3):])
    if detail:
        assert attrs[1].endswith(b"\0") and b"read-only" in attrs[1]
    else:
        assert not attrs
d.send(query(18, 5, struct.pack("=IIQ", 0, 1, 0)))
link, ack = headers(d.recv(8192))
assert link[0] == 16 and ack[0] == 2 and len(ack[1]) == 20 and ack[1][:4] == bytes(4)
with socket.socket() as plain:
    expect(errno.ENOPROTOOPT, plain.getsockopt, 270, 10)
    expect(errno.ENOPROTOOPT, plain.setsockopt, 270, 11, 1)

for i in range(260):
    with new() as v:
        v.bind((0, 0))
a, b = socket.socketpair()
with a, b:
    assert a.getsockopt(1, 39) == socket.AF_UNIX
    assert a.sendmsg([b"pa", b"ir"]) == 4 and b.recvmsg(64)[0] == b"pair"
expect(errno.EAFNOSUPPORT, socket.socket, socket.AF_NETLINK, socket.SOCK_RAW, 4)
expect(errno.EAFNOSUPPORT, socket.socket, socket.AF_NETLINK, socket.SOCK_STREAM, 0)
expect(errno.EAFNOSUPPORT, socket.socket, socket.AF_INET, socket.SOCK_RAW, 1)
d.close()
t.close()
