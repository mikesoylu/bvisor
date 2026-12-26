"""Native Linux and userspace TCP loopback behavior."""
import ctypes as ct
import errno
import os
import select
import signal
import socket
import struct
import threading
import time

S = socket.SOL_SOCKET


def error(op, expected):
    try:
        op()
    except OSError as exc:
        assert exc.errno == expected, (exc, expected)
    else:
        raise AssertionError(expected)


def broken_pipe(endpoint):
    mask = {signal.SIGPIPE}
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, mask)
    original = signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    try:
        error(lambda: endpoint.sendmsg([b'x'], [], socket.MSG_NOSIGNAL), errno.EPIPE)
        error(lambda: endpoint.send(b'x', socket.MSG_NOSIGNAL), errno.EPIPE)
        assert not (signal.sigpending() & mask)
        error(lambda: endpoint.send(b'x'), errno.EPIPE)
        info = signal.sigtimedwait(mask, 0)
        assert info and info.si_signo == signal.SIGPIPE and info.si_code == 0
        assert info.si_pid == os.getpid() and info.si_uid == os.getuid()
    finally:
        signal.signal(signal.SIGPIPE, original)
        signal.pthread_sigmask(signal.SIG_SETMASK, previous)


def stream(family):
    s = socket.socket(family, socket.SOCK_STREAM)
    assert s.getsockopt(S, socket.SO_DOMAIN) == family
    assert s.getsockopt(S, socket.SO_TYPE) == socket.SOCK_STREAM
    assert s.getsockopt(S, socket.SO_PROTOCOL) == socket.IPPROTO_TCP
    assert not os.get_inheritable(s.fileno())
    return s


def tcp_state(s, expected):
    # Linux can acknowledge the peer FIN asynchronously.
    until = time.monotonic() + 1
    while True:
        current = s.getsockopt(6, socket.TCP_INFO, 1)[0]
        if current == expected:
            return
        assert time.monotonic() < until, (current, expected)
        time.sleep(.005)


def rows(s):
    name = 'tcp' if s.family == socket.AF_INET else 'tcp6'
    records = open('/proc/net/' + name).read().splitlines()[1:]
    ino = os.fstat(s.fileno()).st_ino
    data, = [r.split() for r in records if len(r.split()) >= 10 and int(r.split()[9]) == ino]
    assert int(data[1].split(':')[1], 16) == s.getsockname()[1]
    assert all(int(r.split()[6]) != ino for r in open('/proc/net/unix').read().splitlines()[1:] if r.strip())
    return data


def handshake_information(family, host):
    def value(row, offset):
        return struct.unpack_from("I", row, offset)[0]

    def info(s):
        return s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 248)

    with stream(family) as listener, stream(family) as writer:
        writer.setsockopt(6, socket.TCP_MAXSEG, 1200)
        listener.setsockopt(6, socket.TCP_MAXSEG, 1440)
        assert writer.getsockopt(6, socket.TCP_MAXSEG) == 1200
        listener.bind((host, 0))
        listener.listen(5)
        writer.connect(listener.getsockname())
        listener.setsockopt(6, socket.TCP_MAXSEG, 1000)
        with listener.accept()[0] as reader, writer.dup() as alias:
            row = info(writer)
            overhead = 12 if row[5] & 1 else 0
            send_size = 1200 - overhead
            for current, local in ((alias, 1200), (reader, 1440)):
                row = info(current)
                assert len(row) == 248 and row[0] == 1
                assert value(row, 8) >= 200000
                assert value(row, 16) == current.getsockopt(6, socket.TCP_MAXSEG) == send_size
                assert value(row, 60) == (65535 if family == 2 else 65536)
                assert value(row, 80) >= 10 and value(row, 76) > value(row, 80)
                assert value(row, 84) == local - overhead, (value(row, 84), local, overhead)
                short = current.getsockopt(6, socket.TCP_INFO, 20)
                assert len(short) == 20 and value(short, 16) == send_size
            alias.setsockopt(6, socket.TCP_MAXSEG, 900)
            assert writer.getsockopt(6, socket.TCP_MAXSEG) == send_size
            data = b"z" * (send_size * 2 + 9)
            assert alias.sendmsg([data[:100], data[100:]]) == len(data)
            assert reader.recv(len(data), socket.MSG_WAITALL) == data
            tx, rx = info(writer), info(reader)
            assert value(tx, 156) >= 3 and value(rx, 152) >= 3
            assert value(tx, 136) >= value(tx, 156) and value(rx, 140) >= value(rx, 152)
            assert value(rx, 20) <= send_size
        with stream(family) as second:
            second.connect(listener.getsockname())
            with listener.accept()[0] as child:
                assert child.getsockopt(6, socket.TCP_MAXSEG) == 1000 - overhead


for family, host in ((socket.AF_INET, '127.0.0.1'), (socket.AF_INET6, '::1')):
    handshake_information(family, host)
    # A second client's data can wake accept before an earlier idle
    # connection. The deferred FIN must later make that client visible.
    with stream(family) as server, stream(family) as idle, stream(family) as ready:
        server.setsockopt(6, socket.TCP_DEFER_ACCEPT, 7)
        server.bind((host, 0))
        server.listen(5)
        server.setblocking(False)
        target = server.getsockname()
        idle.connect(target)
        ready.connect(target)
        with select.epoll() as poll:
            poll.register(server, select.EPOLLIN)
            assert not poll.poll(0)
            assert not select.select([server], [], [], .01)[0]
            error(server.accept, errno.EAGAIN)
            ready.sendall(b'first')
            assert poll.poll(1) == [(server.fileno(), select.EPOLLIN)]
            with server.accept()[0] as child:
                assert child.getpeername() == ready.getsockname()
                assert child.getsockopt(6, socket.TCP_DEFER_ACCEPT) == 0
                assert child.recv(5, socket.MSG_WAITALL) == b'first'
            assert not poll.poll(0)
            idle.shutdown(socket.SHUT_WR)
            assert poll.poll(1) == [(server.fileno(), select.EPOLLIN)]
            with server.accept()[0] as child:
                assert child.getpeername() == idle.getsockname()
                assert child.recv(1) == b''
            assert not poll.poll(0)

    with stream(family) as server, stream(family) as client:
        error(server.getpeername, errno.ENOTCONN)
        server.bind((host, 0))
        dest = server.getsockname()
        assert dest[1] > 0
        server.setsockopt(S, socket.SO_KEEPALIVE, 1)
        server.listen(8)
        with stream(family) as other:
            error(lambda: other.bind(dest), errno.EADDRINUSE)
        server.setblocking(False)
        assert server.getsockopt(S, socket.SO_ACCEPTCONN) == 1
        assert int(rows(server)[3], 16) == 10
        listener_events = select.poll()
        listener_events.register(server, select.POLLIN | select.POLLOUT)
        assert not listener_events.poll(0)
        # A passive socket is not writable. This also applies to direct
        # select, epoll and mixed poll sets after a buffer change.
        with select.epoll() as epoll:
            epoll.register(server, select.EPOLLIN | select.EPOLLOUT)
            assert not epoll.poll(0)
            server.setsockopt(S, socket.SO_SNDBUF, 32768)
            server.listen(8)
            assert server.getsockopt(S, socket.SO_SNDBUF) == 65536
            event = os.eventfd(0)
            try:
                listener_events.register(event, select.POLLIN)
                assert not epoll.poll(0) and not listener_events.poll(0)
                assert select.select([server], [server], [], 0) == ([], [], [])
                listener_events.unregister(event)
            finally:
                os.close(event)
        error(server.accept, errno.EAGAIN)
        client.setblocking(False)
        assert client.connect_ex(dest) == errno.EINPROGRESS
        assert select.select([], [client], [], 1)[1] == [client]
        assert client.getsockopt(S, socket.SO_ERROR) == 0
        assert client.getpeername() == dest
        assert listener_events.poll(1000) == [(server.fileno(), select.POLLIN)]
        with server.dup() as other, select.epoll() as epoll:
            epoll.register(other, select.EPOLLIN | select.EPOLLOUT)
            assert epoll.poll(1) == [(other.fileno(), select.EPOLLIN)]
            assert select.select([other], [other], [], 1) == ([other], [], [])
            child, address = other.accept()
            assert not epoll.poll(0)
            assert child.getsockopt(S, socket.SO_SNDBUF) == 65536
        with child:
            assert int(rows(child)[3], 16) == 1
            assert child.getpeername() == client.getsockname() == address
            assert child.getsockname() == dest
            assert not os.get_inheritable(child.fileno())
            assert os.get_blocking(child.fileno())
            assert child.getsockopt(S, socket.SO_KEEPALIVE) == 1
            assert child.getsockopt(S, socket.SO_PEERCRED, 12) == struct.pack("iii", 0, -1, -1)
            assert not select.select([server], [], [], 0)[0]
            server.listen(16)
            vectors = [bytes([i % 256]) for i in range(1024)]
            assert client.sendmsg(vectors) == 1024
            buffers = [bytearray(1) for _ in vectors]
            assert child.recvmsg_into(buffers, 0, socket.MSG_WAITALL)[0] == 1024
            assert b''.join(buffers) == b''.join(vectors)
            # Neither the accepted low alias nor a high client queue
            # may expose Unix-stream behavior for TCP receive flags.
            for sender, receiver in ((client, child), (child, client)):
                sender.sendall(b'abcdefgh')
                with receiver.dup() as alias:
                    data = bytearray(b'-' * 8)
                    error(lambda: alias.recv_into(data, 8, socket.MSG_ERRQUEUE | socket.MSG_DONTWAIT), errno.EAGAIN)
                    assert alias.recv_into(data, 5, socket.MSG_TRUNC | socket.MSG_PEEK) == 5
                    assert data == b'--------'
                    assert receiver.recv_into(data, 3, socket.MSG_TRUNC) == 3
                    assert data == b'--------'
                    assert alias.recv(5, socket.MSG_WAITALL) == b'defgh'
            assert client.sendmsg([b'one', b'two']) == 6
            assert child.recv(3, socket.MSG_PEEK) == b'one'
            assert child.recvmsg(6, 64, socket.MSG_WAITALL) == (b'onetwo', [], 0, None)
            with child.dup() as alias:
                alias.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                assert child.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY) == 1
                assert os.writev(alias.fileno(), [b's', b'tream']) == 6
            client.setblocking(True)
            assert client.recv(6, socket.MSG_WAITALL) == b'stream'
            # httpd-style child processes move accepted sockets to a
            # low slot before reading a request. The alias must retain
            # its TCP identity and bidirectional byte stream.
            target = os.open('/dev/null', os.O_RDWR)
            os.dup2(child.fileno(), target)
            with socket.socket(fileno=target) as dup:
                assert dup.family == family and dup.getpeername() == address
                client.sendall(b'GET')
                assert os.read(target, 3) == b'GET'
                assert os.write(target, b'ok') == 2
                assert client.recv(2, socket.MSG_WAITALL) == b'ok'
            # Clients use the same connected-stream rule. A passive
            # socket still needs its dispatch slot for the accept marker.
            target = os.open('/dev/null', os.O_RDWR)
            if os.uname().release.endswith('-bvisor') and 512 <= server.fileno() < 1024:
                error(lambda: os.dup2(server.fileno(), target), errno.EOPNOTSUPP)
            os.dup2(client.fileno(), target, inheritable=False)
            with socket.socket(fileno=target) as dup:
                assert dup.family == family and dup.getpeername() == dest
                assert not os.get_inheritable(target)
                assert os.write(target, b'GET') == 3
                assert child.recv(3, socket.MSG_WAITALL) == b'GET'
                child.sendall(b'ok')
                assert os.read(target, 2) == b'ok'
            child.setsockopt(6, 36, 1)
            client.sendall(b'abcdefg')
            assert select.select([child], [], [], 1)[0]
            assert int(rows(child)[4].split(':')[1], 16) == 7
            data, extra, flags, source = child.recvmsg(4, 64)
            assert int(rows(child)[4].split(':')[1], 16) == 3
            assert (data, flags, source) == (b'abcd', 0, None)
            assert extra == [(6, 36, struct.pack("I", 3))], extra
            assert child.recv(3) == b'efg'
            if os.uname().release.endswith('-bvisor'):
                # A TCP connection cannot carry Unix descriptor grants.
                rights = struct.pack('i', 1)
                error(lambda: client.sendmsg([b'x'], [(S, socket.SCM_RIGHTS, rights)]), errno.EPERM)
            tcp_state(child, 1)
            client.shutdown(socket.SHUT_WR)
            broken_pipe(client)
            assert child.recv(2) == b''
            tcp_state(client, 5)
            assert int(rows(client)[3], 16) == 5
            assert int(rows(child)[3], 16) == 8
            tcp_state(child, 8)
            child.sendall(b'end')
            child.shutdown(socket.SHUT_WR)
            broken_pipe(child)
            assert client.recv(3) == b'end' and client.recv(1) == b''
            tcp_state(child, 7)
            tcp_state(client, 7)

    # A local read shutdown must not look like a remote FIN. The
    # client remains established until the last accepted alias closes.
    with stream(family) as listener, stream(family) as client:
        listener.bind((host, 0))
        listener.listen()
        client.connect(listener.getsockname())
        peer, _ = listener.accept()
        with peer.dup() as alias:
            peer.close()
            client.shutdown(socket.SHUT_RD)
            tcp_state(client, 1)
            tcp_state(alias, 1)
        tcp_state(client, 8)

    # Blocking accept must not stall the context that handles connect.
    with stream(family) as listener:
        listener.bind((host,0))
        listener.listen()
        listener.setsockopt(S, socket.SO_RCVTIMEO, struct.pack('ll', 0, 20000))
        error(listener.accept, errno.EAGAIN)
        listener.setsockopt(S, socket.SO_RCVTIMEO, struct.pack('ll', 2, 0))
        target = listener.getsockname()
        def produce():
            time.sleep(.03)
            with stream(family) as writer:
                writer.connect(target)
                writer.sendall(b'message')
                assert writer.recv(1) == b'.'

        worker = threading.Thread(target=produce)
        worker.start()
        conn, src = listener.accept()
        with conn:
            assert conn.getpeername() == src
            assert conn.recv(7, socket.MSG_WAITALL) == b'message'
            conn.sendall(b'.')
        worker.join(timeout=3)
        assert not worker.is_alive()

    # Closed listeners release their ports. Both connection modes
    # report the same refusal, via errno and SO_ERROR respectively.
    with stream(family) as port:
        port.bind((host,0))
        dst = port.getsockname()
        with stream(family) as test:
            error(lambda: test.connect(dst), errno.ECONNREFUSED)
        with stream(family) as test:
            test.setblocking(False)
            assert test.connect_ex(dst) == errno.EINPROGRESS
            assert select.select([], [test], [], 1)[1]
            notifications = select.poll()
            notifications.register(test, select.POLLERR)
            events = notifications.poll(1000)
            assert events and events[0][1] & select.POLLERR, events
            assert test.getsockopt(S, socket.SO_ERROR) == errno.ECONNREFUSED
            assert test.getsockopt(S, socket.SO_ERROR) == 0

with stream(socket.AF_INET6) as server, stream(socket.AF_INET) as client:
    server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    server.bind(('::', 0))
    server.listen()
    client.connect(('127.0.0.1', server.getsockname()[1]))
    child, source = server.accept()
    with child:
        assert source[:2] == ('::ffff:127.0.0.1', client.getsockname()[1])
        assert child.getsockname()[0] == '::ffff:127.0.0.1'
        assert child.getpeername() == source

# The runtime owns a bounded table. Closed generations and their
# accepted peers must not count against the long-lived server's quota.
with stream(socket.AF_INET) as server:
    server.bind(('127.0.0.1', 0))
    server.listen()
    target = server.getsockname()
    for i in range(270):
        with socket.socket() as client:
            client.connect(target)
            conn, address = server.accept()
            with conn:
                assert conn.getpeername() == address


# Bulk transfers must work in both directions on a connected stream.
# They must never consume a passive listener's readiness indicator.
with stream(socket.AF_INET) as server, stream(socket.AF_INET) as client:
    server.bind(('127.0.0.1', 0))
    server.listen(2)
    client.connect(server.getsockname())
    rd, wr = os.pipe()
    doc = os.memfd_create("stream")
    try:
        os.write(doc, b"header")
        error(lambda: os.sendfile(server.fileno(), doc, 0, 6), errno.EPIPE)
        error(lambda: os.splice(server.fileno(), wr, 1, flags=os.SPLICE_F_NONBLOCK), errno.ENOTCONN)
        with server.accept()[0] as child:
            # Each write exceeds one bounded supervisor memory copy.
            payload = bytes(range(256)) * 640
            for write in (client.send, lambda data: client.sendmsg([data]),
                          lambda data: os.writev(client.fileno(), [data])):
                amount = write(payload)
                assert 0 < amount <= len(payload)
                assert child.recv(amount, socket.MSG_WAITALL) == payload[:amount]
            # If one item is short, sendmmsg must leave the next
            # entry untouched, even when its byte would fit.
            body = ct.create_string_buffer(payload + b'z')
            address = ct.addressof(body)
            first = (ct.c_ulong * 2)(address, len(payload))
            last = (ct.c_ulong * 2)(address + len(payload), 1)
            batch = (ct.c_ulong * 16)()
            batch[2], batch[3] = ct.addressof(first), 1
            batch[10], batch[11], batch[15] = ct.addressof(last), 1, 0xfeed
            count = ct.CDLL(None).syscall(307, client.fileno(), batch, 2, socket.MSG_DONTWAIT)
            assert 0 < batch[7] <= len(payload)
            if batch[7] < len(payload):
                assert count == 1 and batch[15] == 0xfeed, (count, batch[7], batch[15])
            else:
                assert count in (1, 2)
            expected = payload[:batch[7]] + (b'z' if count == 2 else b'')
            assert child.recv(len(expected), socket.MSG_WAITALL) == expected
            error(lambda: child.recv(1, socket.MSG_DONTWAIT), errno.EAGAIN)
            assert os.sendfile(client.fileno(), doc, 0, 6) == 6
            assert child.recv(6) == b"header"
            os.write(wr, b'abcdefg')
            assert os.splice(rd, child.fileno(), 7) == 7
            assert os.splice(client.fileno(), wr, 7) == 7
            assert os.read(rd, 7) == b'abcdefg'
    finally:
        os.close(rd)
        os.close(wr)
        os.close(doc)

print('TCP loopback passed')
