"""Blocking TCP reads after the last peer of the file table has exited."""
import os
import socket
import struct
import sys
import threading
import time


def receive(client, peer):
    # A join can complete just before the supervisor consumes the
    # last thread-exit event. Exercise both the transition and steady state.
    for _ in range(24):
        client.sendall(b"data")
        assert os.read(peer.fileno(), 8) == b"data"
        client.sendall(b"four")
        result = bytearray(b"??????")
        assert os.readv(peer.fileno(), [memoryview(result)[:1], memoryview(result)[1:]]) == 4
        assert result == b"four??"
        client.sendall(b"allbytes")
        assert peer.recv(8, socket.MSG_WAITALL) == b"allbytes"


def short_read(client, peer):
    peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, struct.pack("ll", 0, 80000))
    client.sendall(b"xy")
    start = time.monotonic()
    assert os.read(peer.fileno(), 8) == b"xy"
    assert 0.035 < time.monotonic() - start < 2
    peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, bytes(16))


with socket.socket() as listener, socket.socket() as client:
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    client.connect(listener.getsockname())
    with listener.accept()[0] as peer:
        peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVLOWAT, 4)
        reader, writer = os.pipe()
        child = os.fork()
        if not child:
            os.close(writer)
            assert os.read(reader, 1) == b"x"
            os._exit(0)
        os.close(reader)
        if sys.argv[1] == "live":
            receive(client, peer)
        os.write(writer, b"x")
        os.close(writer)
        assert os.waitpid(child, 0) == (child, 0)
        if sys.argv[1] == "reaped":
            receive(client, peer)
            short_read(client, peer)
        if sys.argv[1] == "joined":
            thread = threading.Thread(target=lambda: None)
            thread.start()
            thread.join()
            receive(client, peer)
            short_read(client, peer)
print("TCP reads after fork passed")
