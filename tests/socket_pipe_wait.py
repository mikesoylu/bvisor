"""A below-threshold TCP receiver must not hide pipe wakeups or hangups."""
import os
import select
import socket
import threading
import time


def after_delay(operation):
    def run():
        time.sleep(.02)
        operation()
    worker = threading.Thread(target=run)
    worker.start()
    return worker


def exercise(client, peer):
    peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVLOWAT, 4)
    client.sendall(b'a')
    reader, writer = os.pipe()
    alias = os.dup(reader)
    try:
        poller = select.poll()
        with select.epoll() as ep:
            for target in (peer, reader, alias):
                ep.register(target, select.EPOLLIN)
                poller.register(target, select.POLLIN)
            read = {reader: select.POLLIN, alias: select.POLLIN}
            for wait in (
                lambda: dict(poller.poll(-1)),
                lambda: dict(ep.poll(1)),
                lambda: {fd: 1 for fd in select.select([reader, alias, peer], [], [], 1)[0]},
            ):
                sender = after_delay(lambda: os.write(writer, b'!'))
                try:
                    result = wait()
                    assert result == read, (result, read)
                finally:
                    sender.join()
                assert os.read(reader, 1) == b'!'
                assert not ep.poll(0)
            poller.register(writer, select.POLLOUT)
            assert dict(poller.poll(0)) == {writer: select.POLLOUT}
            poller.unregister(writer)
            closer = after_delay(lambda: os.close(writer))
            try:
                assert dict(ep.poll(1)) == {reader: select.EPOLLHUP, alias: select.EPOLLHUP}
            finally:
                closer.join()
                writer = -1
            assert dict(poller.poll(0)) == {reader: select.POLLHUP, alias: select.POLLHUP}
            assert os.read(alias, 1) == b''
            assert not select.select([peer], [], [], 0)[0]
            client.sendall(b'bcd')
            assert peer.recv(8) == b'abcd'
    finally:
        os.close(alias)
        os.close(reader)
        if writer >= 0:
            os.close(writer)


for family, host in ((socket.AF_INET, '127.0.0.1'), (socket.AF_INET6, '::1')):
    with socket.socket(family) as listener, socket.socket(family) as client:
        listener.bind((host, 0))
        listener.listen()
        client.connect(listener.getsockname())
        with listener.accept()[0] as peer:
            exercise(client, peer)
print('TCP pipe wakeups passed')
