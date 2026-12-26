"""Mixed UDP waits distinguish an asynchronous error from packet data."""
import errno
import os
import select
import socket
import threading
import time


def exercise(family, host, level, option, connected, extended):
    with socket.socket(family, socket.SOCK_DGRAM) as client, select.epoll() as events:
        client.bind((host, 0))
        with socket.socket(family, socket.SOCK_DGRAM) as sink:
            sink.bind((host, 0))
            destination = sink.getsockname()
        if connected:
            client.connect(destination)
        if extended:
            client.setsockopt(level, option, 1)
        reader, writer = os.pipe()
        try:
            poller = select.poll()
            for watched in (reader, client):
                events.register(watched, select.EPOLLIN)
                poller.register(watched, select.POLLIN)
            fd = client.fileno()
            assert not poller.poll(0)
            assert not events.poll(0)

            def notify():
                time.sleep(.025)
                if connected:
                    assert client.send(b'ping') == 4
                else:
                    assert client.sendto(b'ping', destination) == 4

            for wait in (lambda: poller.poll(1000), lambda: events.poll(1), lambda: events.poll()):
                thread = threading.Thread(target=notify)
                thread.start()
                try:
                    ready = wait()
                    assert ready == [(fd, select.POLLERR)], (connected, extended, ready)
                finally:
                    thread.join()
                os.write(writer, b'p')
                expected = {fd: select.POLLERR, reader: select.POLLIN}
                assert dict(poller.poll(0)) == expected
                assert dict(events.poll(0)) == expected
                assert os.read(reader, 1) == b'p'
                assert client.getsockopt(1, socket.SO_ERROR) == errno.ECONNREFUSED
                if extended:
                    assert poller.poll(0) == [(fd, select.POLLERR)]
                    assert events.poll(0) == [(fd, select.EPOLLERR)]
                    assert select.select([fd, reader], [], [fd], 0) == ([fd], [], [])
                    packet = client.recvmsg(32, 128, socket.MSG_ERRQUEUE)
                    assert packet[0] == b'ping' and packet[2] == socket.MSG_ERRQUEUE
                assert not poller.poll(0)
                assert not events.poll(0)
                assert client.getsockopt(1, socket.SO_ERROR) == 0
        finally:
            os.close(reader)
            os.close(writer)


for params in ((socket.AF_INET, '127.0.0.1', 0, 11), (socket.AF_INET6, '::1', 41, 25)):
    for modes in ((True, True), (True, False), (False, True)):
        exercise(*params, *modes)
print("Mixed UDP error waits passed")
