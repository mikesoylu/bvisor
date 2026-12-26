"""Interrupted scalar sends must enqueue each private message once."""
import ctypes as ct
import errno
import os
import signal
import socket
import threading
import time

records = [i.to_bytes(2, 'little') + bytes([i]) * 93 for i in range(72)]


def burst(sock, target=None):
    limit = time.monotonic() + 3

    def alarm(*_):
        if time.monotonic() > limit:
            raise TimeoutError('stalled send')

    signal.signal(signal.SIGALRM, alarm)
    signal.setitimer(signal.ITIMER_REAL, .001, .001)
    try:
        for packet in records:
            sent = sock.send(packet) if target is None else sock.sendto(packet, target)
            assert sent == len(packet)
    finally:
        while True:
            try:
                signal.setitimer(signal.ITIMER_REAL, 0)
                break
            except OSError as exc:
                if exc.errno != errno.EINTR:
                    raise


def thread_prefix(writer, reader):
    result = []
    task = threading.Thread(target=lambda: result.append(writer.send(b'worker', socket.MSG_NOSIGNAL)))
    task.start()
    task.join(3)
    assert not task.is_alive() and result == [6]
    assert reader.recv(6) == b'worker'


def stream(left, right):
    thread_prefix(left, right)
    burst(left)
    left.shutdown(socket.SHUT_WR)
    data = bytearray()
    while part := right.recv(4096):
        data.extend(part)
    assert data == b''.join(records), len(data)
    try:
        left.send(b'closed', socket.MSG_NOSIGNAL)
        raise AssertionError('missing EPIPE')
    except BrokenPipeError:
        pass


for family, host in ((socket.AF_INET, '127.0.0.1'), (socket.AF_INET6, '::1')):
    with socket.socket(family) as listener, socket.socket(family) as client:
        listener.bind((host, 0))
        listener.listen()
        client.connect(listener.getsockname())
        with listener.accept()[0] as peer:
            stream(client, peer)
    with socket.socket(family, socket.SOCK_DGRAM) as receiver, socket.socket(family, socket.SOCK_DGRAM) as sender:
        receiver.bind((host, 0))
        sender.connect(receiver.getsockname())
        receiver.setblocking(False)
        thread_prefix(sender, receiver)
        target = receiver.getsockname()
        for address in (None, target, None):
            burst(sender, address)
            for packet in records:
                assert receiver.recv(256) == packet
            try:
                receiver.recv(1)
                raise AssertionError('duplicate datagram')
            except BlockingIOError:
                pass
        # Do not turn a failed address or payload copy into a
        # connected send. A following operation may reuse the pin.
        libc = ct.CDLL(None, use_errno=True)
        with sender.dup() as alias:
            assert libc.sendto(alias.fileno(), b'x', 1, 0, ct.c_void_p(-1), 16) == -1
            assert ct.get_errno() == errno.EFAULT
            assert alias.sendto(b'alias', target) == 5 and receiver.recv(8) == b'alias'
        assert sender.send(b'') == 0 and receiver.recv(1) == b''
        assert sender.send(b'head', socket.MSG_MORE) == 4
        assert sender.send(b'tail') == 4 and receiver.recv(9) == b'headtail'

# All-slot mode can encounter an ordinary Unix socket or a reused fd.
left, right = socket.socketpair()
with left, right:
    stream(left, right)
with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sender, socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as peer:
    name = b'\x00bvisor-scalar-' + str(os.getpid()).encode()
    peer.bind(name)
    assert sender.sendto(b'path', name) == 4 and peer.recv(8) == b'path'
r, w = os.pipe()
try:
    libc = ct.CDLL(None, use_errno=True)
    assert libc.send(w, b'x', 1, 0) == -1 and ct.get_errno() == errno.ENOTSOCK
finally:
    os.close(r)
    os.close(w)
print('Private sends passed')
