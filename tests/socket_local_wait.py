"""A local wakeup socket can interrupt an event loop below a TCP threshold."""
import os
import select
import selectors
import socket
import threading
import time


def exercise(reader, writer, kind):
    wake, peer = socket.socketpair(type=kind)
    with wake, peer, wake.dup() as alias, selectors.DefaultSelector() as selector:
        wake.setblocking(False)
        selector.register(wake, selectors.EVENT_READ)
        selector.register(alias, selectors.EVENT_READ)
        selector.register(reader, selectors.EVENT_READ)
        events = select.poll()
        for item in (wake, alias, reader):
            events.register(item, select.POLLIN)
        assert not events.poll(0)
        assert not selector.select(0)
        wanted = {wake.fileno(), alias.fileno()}
        for wait in (
            lambda: {key.fd for key, mask in selector.select(1) if mask & selectors.EVENT_READ},
            lambda: {fd for fd, mask in events.poll(1000) if mask & select.POLLIN},
            lambda: set(select.select([wake.fileno(), alias.fileno(), reader.fileno()], [], [], 1)[0]),
        ):
            def notify():
                time.sleep(.02)
                peer.sendall(b"wake")

            worker = threading.Thread(target=notify)
            worker.start()
            try:
                ready = wait()
                assert ready == wanted, (ready, wanted)
            finally:
                worker.join()
            assert alias.recv(4, socket.MSG_PEEK) == b"wake"
            assert wake.recv(4) == b"wake"
            assert not os.get_blocking(alias.fileno())
        if kind != socket.SOCK_DGRAM:
            peer.shutdown(socket.SHUT_WR)
            assert {key.fd for key, _ in selector.select(1)} == wanted
            assert wake.recv(1) == b""
        assert not select.select([reader], [], [], 0)[0]
        writer.sendall(b"bcd")
        assert reader.recv(4) == b"abcd"


for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM, socket.SOCK_SEQPACKET):
    with socket.socket() as server, socket.socket() as client:
        server.bind(("127.0.0.1", 0))
        server.listen()
        client.connect(server.getsockname())
        with server.accept()[0] as receiver:
            receiver.setsockopt(socket.SOL_SOCKET, socket.SO_RCVLOWAT, 4)
            client.sendall(b"a")
            exercise(receiver, client, kind)
print("TCP local socket wakeups passed")
