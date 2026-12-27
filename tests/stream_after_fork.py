"""Blocking TCP reads after the last peer of the file table has exited."""
import os
import socket
import struct
import sys
import threading
import time


def receive(client, peer):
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
            # Python can release join() before the thread leaves Linux's
            # task list. Check the transition immediately, but count the
            # steady-state reads only once there is a single task.
            client.sendall(b"join")
            assert os.read(peer.fileno(), 4) == b"join"
            deadline = time.monotonic() + 2
            while True:
                try:
                    os.stat(f"/proc/self/task/{thread.native_id}")
                except FileNotFoundError:
                    break
                assert time.monotonic() < deadline, "joined reader still present"
                time.sleep(0.001)
            receive(client, peer)
            short_read(client, peer)
print("TCP reads after fork passed")
