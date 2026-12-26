"""Finite, read-only TCP polls with low water marks use the original timeout."""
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
