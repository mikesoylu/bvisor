"""Read-only IP queue lengths follow the open socket and ignore listeners' markers."""
import ctypes
import errno
import fcntl
import os
import select
import socket
import struct
import termios


def count(fd):
    data = fcntl.ioctl(fd, termios.FIONREAD, b'____guard')
    assert data[4:] == b'guard'
    return struct.unpack_from('i', data)[0]


def rejected(fd, expected):
    lib = ctypes.CDLL(None, use_errno=True)
    assert lib.ioctl(fd.fileno(), termios.FIONREAD, None) == -1
    assert ctypes.get_errno() == expected


for family, host in ((socket.AF_INET, '127.0.0.1'), (socket.AF_INET6, '::1')):
    with socket.socket(family) as listener, socket.socket(family) as client:
        assert count(listener) == count(client) == 0
        rejected(listener, errno.EFAULT)
        listener.bind((host, 0))
        assert count(listener) == 0
        listener.listen()
        rejected(listener, errno.EINVAL)
        client.connect(listener.getsockname())
        rejected(listener, errno.EINVAL)
        with listener.accept()[0] as peer, peer.dup() as alias:
            assert count(peer) == count(alias) == 0
            client.sendall(b'hello')
            assert alias.recv(5, socket.MSG_WAITALL | socket.MSG_PEEK) == b'hello'
            rejected(peer, errno.EFAULT)
            assert count(peer) == count(alias) == 5
            assert alias.recv(2) == b'he'
            assert count(peer) == count(alias) == 3
            client.shutdown(socket.SHUT_WR)
            assert peer.recv(8, socket.MSG_WAITALL) == b'llo'
            assert count(alias) == 0
            peer.sendall(b'abc')
            assert client.recv(3, socket.MSG_WAITALL | socket.MSG_PEEK) == b'abc'
            assert count(client) == 3
            assert client.recv(3) == b'abc'
            assert count(client) == 0

    with socket.socket(family, socket.SOCK_DGRAM) as reader, socket.socket(family, socket.SOCK_DGRAM) as writer:
        reader.bind((host, 0))
        writer.connect(reader.getsockname())
        with reader.dup() as alias:
            assert count(reader) == 0
            for p in (b'', b'one', b'second'):
                assert writer.send(p) == len(p)
            assert select.select([reader], [], [], 1)[0] == [reader]
            assert count(alias) == 0
            assert reader.recv(2) == b''
            rejected(reader, errno.EFAULT)
            assert count(reader) == count(alias) == 3
            assert reader.recv(1) == b'o'
            assert count(alias) == 6
            assert alias.recv(8) == b'second'
            assert count(reader) == 0

    # A listener or receive marker must survive an alias. Recycle the
    # same port repeatedly after the last close, interleaving unrelated
    # controls and alternating UDP and TCP watcher counts.
    for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
        with socket.socket(family, kind) as seed:
            seed.bind((host, 0))
            address = seed.getsockname()
        for _ in range(8):
            with socket.socket(family, kind) as original:
                original.bind(address)
                if kind == socket.SOCK_STREAM:
                    original.listen()
                alias = original.dup()
            with alias, socket.socket(family, kind) as contender:
                assert alias.getsockname() == address
                try:
                    contender.bind(address)
                except OSError as exc:
                    assert exc.errno == errno.EADDRINUSE
                else:
                    raise AssertionError('live alias lost its binding')
                alias.close()
                contender.bind(address)
                if kind == socket.SOCK_DGRAM:
                    with socket.socket(family, kind) as sender:
                        assert sender.sendto(b'z', address) == 1
                        assert contender.recv(1) == b'z'
                else:
                    contender.listen()
                    assert not select.select([contender], [], [], 0)[0]

# Unrelated local queues retain native status and byte counts.
left, right = socket.socketpair()
with left, right:
    right.sendall(b'xyz')
    assert count(left) == 3 and left.recv(3) == b'xyz'
r, w = os.pipe()
try:
    os.write(w, b'data')
    assert count(r) == 4 and os.read(r, 4) == b'data'
finally:
    os.close(r)
    os.close(w)
print('IP queue lengths passed')
