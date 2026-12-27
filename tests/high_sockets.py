"""Exercise high socket stops, device redirects and ordinary file aliases."""
import ctypes as ct
import errno
import fcntl
import os
import socket


def duplicate(fd):
    result = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 512)
    assert 512 <= result < 1024
    return result


def check_stream(local, peer):
    fd = local.fileno()
    assert 512 <= fd < 1024, fd
    for i in range(16):
        data = bytes([i]) * (17 + i)
        assert os.write(fd, data) == len(data)
        assert peer.recv(256) == data
        assert os.writev(fd, [data[:6], data[6:]]) == len(data)
        assert peer.recv(256) == data
        peer.sendall(data)
        assert os.read(fd, 256) == data
        peer.sendall(data)
        first, rest = bytearray(5), bytearray(256)
        n, control, bits, _ = local.recvmsg_into([first, rest])
        assert n == len(data) and (first + rest)[:n] == data and not control and not bits
        peer.sendall(data)
        assert local.recvfrom(256)[0] == data
        for flags in (0, socket.MSG_DONTWAIT, socket.MSG_WAITALL, socket.MSG_WAITALL | socket.MSG_DONTWAIT):
            peer.sendall(data)
            length = len(data) if flags == socket.MSG_WAITALL else 256
            assert local.recv(length, flags) == data
        peer.sendall(data)
        a, b = bytearray(3), bytearray(256)
        assert os.readv(fd, [a, b]) == len(data)
        assert (a + b)[:len(data)] == data
    try:
        local.recv(1, socket.MSG_DONTWAIT)
        raise AssertionError('empty stream was readable')
    except BlockingIOError:
        pass
    peer.sendall(b'one')
    assert local.recv(2, socket.MSG_PEEK) == b'on'
    assert local.recv(3, socket.MSG_WAITALL) == b'one'
    assert local.sendmsg([b'one', b'two']) == 6
    assert peer.recv(16) == b'onetwo'
    peer.sendall(b'peer')
    assert local.recvmsg(16)[0] == b'peer'


with socket.socket() as listener, socket.socket() as client:
    listener.bind(('127.0.0.1', 0))
    listener.listen()
    client.connect(listener.getsockname())
    with listener.accept()[0] as peer:
        check_stream(client, peer)
        with socket.socket(fileno=duplicate(client.fileno())) as alias:
            check_stream(alias, peer)


# An ordinary Unix socket must keep its Unix message semantics even
# at the same slot as a closed high IP socket. Exercise both directions.
left, right = socket.socketpair()
with left, right, socket.socket(fileno=duplicate(left.fileno())) as alias:
    check_stream(alias, right)
    with socket.socket(fileno=duplicate(right.fileno())) as other:
        assert alias.sendmsg([b'a']) == 1
        assert other.recv(1) == b'a'


# A high-numbered pipe is still an ordinary file. Socket calls on it
# retain ENOTSOCK and must not consume the pending byte.
r, w = os.pipe()
try:
    with os.fdopen(duplicate(r), 'rb', 0) as reader, os.fdopen(duplicate(w), 'wb', 0) as writer:
        assert os.write(writer.fileno(), b'x') == 1
        libc = ct.CDLL(None, use_errno=True)
        assert libc.recv(reader.fileno(), ct.create_string_buffer(1), 1, 0) == -1
        assert ct.get_errno() == errno.ENOTSOCK
        assert os.read(reader.fileno(), 1) == b'x'
        assert os.writev(writer.fileno(), [b'y', b'z']) == 2
        buf = bytearray(2)
        assert os.readv(reader.fileno(), [buf]) == 2 and buf == b'yz'
finally:
    os.close(r)
    os.close(w)
print('High descriptor checks passed')
