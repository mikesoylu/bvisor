"""TCP readiness, mixed sockets and SO_RCVLOWAT timeouts on IP queues."""
import ctypes
import errno
import select
import socket
import threading
import time


def writer_at(sock, payload, delay=0.015):
    def delayed():
        time.sleep(delay)
        sock.sendall(payload)
    task = threading.Thread(target=delayed)
    task.start()
    return task


for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
    with socket.socket(family) as idle, socket.socket(family, 2) as udp, select.epoll() as events:
        with idle.dup() as alias:
            events.register(udp, select.EPOLLIN)
            events.register(alias, select.EPOLLIN)
            # HUP is visible even when the caller requested only input.
            assert events.poll(0) == [(alias.fileno(), select.EPOLLHUP)]
            assert select.select([idle, udp], [idle], [], 0) == ([idle], [idle], [])
            idle.bind((host, 0))
            assert events.poll(0) == [(alias.fileno(), select.EPOLLHUP)]
            idle.listen(1)
            assert not events.poll(0)
            with socket.socket(family, 2) as other:
                other.bind((host, 0))
                udp.connect(other.getsockname())
                other.close()
                udp.send(b"closed")
                assert events.poll(1) == [(udp.fileno(), select.EPOLLERR)]
                assert udp.getsockopt(1, socket.SO_ERROR) == errno.ECONNREFUSED
                assert not events.poll(0)

    with socket.socket(family) as listener, socket.socket(family) as c:
        listener.bind((host, 0))
        listener.listen(4)
        dest = listener.getsockname()
        c.setsockopt(1, socket.SO_REUSEADDR, 1)
        c.bind((host, 0))
        c.connect(dest)
        # Sharing a client port across distinct destinations never
        # admits a duplicate connection with the same remote tuple.
        with socket.socket(family) as dup:
            dup.setsockopt(1, socket.SO_REUSEADDR, 1)
            dup.bind(c.getsockname())
            assert dup.connect_ex(dest) == errno.EADDRNOTAVAIL
        with listener.accept()[0] as server, server.dup() as alias, select.epoll() as ep:
            alias.setsockopt(1, socket.SO_RCVLOWAT, 4)
            ep.register(alias, select.EPOLLIN)
            poller = select.poll()
            poller.register(server, select.POLLIN)
            methods = (
                lambda ms: select.select([server], [], [], ms/1000)[0],
                poller.poll,
                lambda ms: ep.poll(ms/1000),
            )
            for probe in methods:
                c.sendall(b'a')
                assert not probe(0)
                start = time.monotonic()
                assert not probe(12)
                assert time.monotonic() - start >= .009
                task = writer_at(c, b'bcd')
                assert len(probe(1000)) == 1
                task.join()
                assert server.recv(8) == b'abcd'
            # Sample passive TCP, connected TCP and UDP in one wait.
            # A below-threshold stream must not mask another endpoint.
            with socket.socket(family, 2) as udp, socket.socket(family, 2) as sender:
                udp.bind((host, 0))
                sender.connect(udp.getsockname())
                ep.register(udp, select.EPOLLIN)
                ep.register(listener, select.EPOLLIN)
                poller.register(udp, select.POLLIN)
                poller.register(listener, select.POLLIN)
                c.sendall(b'a')
                assert not ep.poll(0)
                assert not poller.poll(0)
                assert not select.select([server, udp, listener], [], [], 0)[0]
                task = writer_at(sender, b'first')
                assert ep.poll(1) == [(udp.fileno(), select.EPOLLIN)]
                task.join()
                assert poller.poll(0) == [(udp.fileno(), select.POLLIN)]
                assert select.select([server, udp, listener], [], [], 0)[0] == [udp]
                assert udp.recv(16) == b'first'
                # An untimed poll must still honor SO_RCVLOWAT on the
                # connected socket when another descriptor wakes it.
                for nr in (7, 271):
                    task = writer_at(sender, b'next')
                    entries = (ctypes.c_int * 4)(alias.fileno(), 1, udp.fileno(), 1)
                    limit = -1 if nr == 7 else None
                    n = ctypes.CDLL(None).syscall(nr, entries, 2, limit, None, 8)
                    assert n == 1 and entries[1] == 1 and entries[3] == 0x10001, (n, list(entries))
                    task.join()
                    assert udp.recv(16) == b'next'
                for nr in (23, 270):
                    nfds = max(alias.fileno(), udp.fileno()) + 1
                    bits = (ctypes.c_ulong * ((nfds + 63) // 64))()
                    for fd in (alias.fileno(), udp.fileno()):
                        bits[fd // 64] |= 1 << (fd % 64)
                    task = writer_at(sender, b'select')
                    n = ctypes.CDLL(None).syscall(nr, nfds, bits, None, None, None, None)
                    ready = sum(x << (64 * i) for i, x in enumerate(bits))
                    assert n == 1 and ready == 1 << udp.fileno(), (n, ready)
                    task.join()
                    assert udp.recv(16) == b'select'
                task = writer_at(c, b'bcd')
                assert ep.poll(1) == [(alias.fileno(), select.EPOLLIN)]
                task.join()
                assert server.recv(8) == b'abcd'
                ep.unregister(udp)
                ep.unregister(listener)
                poller.unregister(udp)
                poller.unregister(listener)
            # A short receive queue does not hide write capacity or
            # produce the out-of-band write flag of the backing pair.
            rw = select.poll()
            rw.register(server, select.POLLIN | select.POLLOUT | select.POLLWRBAND)
            ep.modify(alias, select.EPOLLIN | select.EPOLLOUT)
            c.sendall(b'x')
            assert rw.poll(0) == [(server.fileno(), select.POLLOUT)]
            assert ep.poll(0) == [(alias.fileno(), select.EPOLLOUT)]
            assert select.select([server], [server], [server], 0) == ([], [server], [])
            assert select.select([server], [c], [server], 0) == ([], [c], [])
            c.sendall(b'yz0')
            assert poller.poll(1000) == [(server.fileno(), select.POLLIN)]
            assert rw.poll(0) == [(server.fileno(), select.POLLIN | select.POLLOUT)]
            assert ep.poll(0) == [(alias.fileno(), select.EPOLLIN | select.EPOLLOUT)]
            assert select.select([server, c], [server], [c], 0) == ([server], [server], [])
            assert server.recv(8) == b'xyz0'
            ep.modify(alias, select.EPOLLIN)
            # A concurrent option change through an alias must wake
            # an existing waiter without sending a second packet.
            c.sendall(b'z')
            assert not ep.poll(0)
            def lower_threshold():
                time.sleep(.015)
                alias.setsockopt(1, socket.SO_RCVLOWAT, 1)
            task = threading.Thread(target=lower_threshold)
            task.start()
            assert ep.poll(1) == [(alias.fileno(), select.EPOLLIN)]
            task.join()
            assert server.recv(8) == b'z'
            alias.setsockopt(1, socket.SO_RCVLOWAT, 4)
            # Below-threshold bytes remain readable at EOF.
            c.sendall(b'a')
            c.shutdown(socket.SHUT_WR)
            for probe in methods:
                assert len(probe(1000)) == 1
            assert server.recv(8) == b'a'
        c.settimeout(1)
        assert c.recv(8) == b''

print('TCP readiness passed')
