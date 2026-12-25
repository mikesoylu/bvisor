import errno, os, select, socket, struct
def request(seq=43, flags=5, kind=16):
    return struct.pack('=IHHII', 20, kind, flags, seq, 0) + b'test'
def check(sock, n, seq=43):
    data, ancillary, flags, address = sock.recvmsg(4096, n)
    assert address == (0, 0) and len(data) == 36
    assert struct.unpack('=IHHIIi', data[:20]) == (36, 2, 256, seq, sock.getsockname()[0], 0)
    assert data[20:] == request(seq)[:16]
    assert flags == (socket.MSG_CTRUNC if n < 28 else 0), (n, flags)
    expect = [] if n < 16 else [(1, 2, bytes(min(n-16, 12)))]
    assert ancillary == expect, (n, ancillary, expect)
def denied(err, op):
    try:
        op()
    except OSError as exc:
        assert exc.errno == err, exc
    else:
        raise AssertionError("unexpected success")
monitor = socket.socket(16, 3 | socket.SOCK_NONBLOCK, 15)
monitor.setsockopt(1, 16, 1)
monitor.bind((0, 1))
alias = monitor.dup()
monitor.close()
port = os.getpid()
assert alias.getsockname() == (port, 1)
assert alias.getsockopt(1, 3) == 3 and alias.getsockopt(1, 38) == 15
assert alias.getsockopt(1, 16) == 1
alias.setsockopt(270, 1, 2)
assert alias.getsockname() == (port, 3)
assert struct.unpack('Q', alias.getsockopt(270, 9, 8)) == (3,)
denied(errno.EOPNOTSUPP, lambda: alias.setsockopt(270, 1, 5))
denied(errno.EPERM, lambda: alias.sendto(request(), (port, 1)))
listener = socket.socket(16, 2, 15)
listener.bind((3001, 2))
assert len([l for l in open('/proc/net/netlink') if l.split()[1] == '15']) == 2
for data in [b'bad', request(flags=1), request(kind=3)]:
    assert alias.sendto(data, (0, 0)) == len(data)
assert select.select([alias, listener], [], [], 0)[0] == []
denied(errno.EAGAIN, lambda: alias.recvmsg(4096, 64))
for n in (0, 1, 15, 16, 17, 24, 27, 28, 29, 32, 64):
    assert alias.send(request()) == 20
    check(alias, n)
assert alias.sendmsg([request(78)[:6], request(78)[6:]]) == 20
assert select.select([alias, listener], [], [], 0)[0] == [alias]
if 'barrier' in globals():
    barrier()
assert alias.getsockopt(1, 16) == 1 and listener.getsockopt(1, 16) == 0
assert alias.getsockname() == (port, 3) and listener.getsockname() == (3001, 2)
check(alias, 32, 78)
alias.setsockopt(270, 2, 1)
assert alias.getsockname() == (port, 2)
alias.setsockopt(1, 16, 0)
assert alias.send(request()) == 20 and alias.recvmsg(64, 64)[1:] == ([], 0, (0, 0))
with socket.socket(socket.AF_UNIX) as other:
    other.setsockopt(1, 16, 1)
    assert other.getsockopt(1, 16) == 1
assert select.select([alias, listener], [], [], 0)[0] == []
os.write(1, b'events restored\n')
