"""A later recvmmsg entry observes options changed through a socket alias."""
import ctypes as c
import socket
import struct
import threading
import time

lib = c.CDLL(None, use_errno=True)
level = socket.SOL_SOCKET


def receive(sender, receiver, immediate):
    payload = c.create_string_buffer(4)
    iov = (c.c_ulong * 4)(c.addressof(payload), 1, c.addressof(payload) + 1, 3)
    msgs = (c.c_ulong * 16)()
    for i in (0, 1):
        msgs[i*8+2] = c.addressof(iov) + i*16
        msgs[i*8+3] = 1
    done = threading.Event()
    if not immediate:
        receiver.setsockopt(level, socket.SO_RCVLOWAT, 3)

    def update():
        time.sleep(.05)
        with receiver.dup() as alias:
            if immediate:
                alias.setsockopt(level, 66, struct.pack("ll", -1, 0))
            else:
                alias.setsockopt(level, socket.SO_RCVLOWAT, 1)
            sender.send(b"a" if immediate else b"abc")
            # A stale option would wait for this extra byte.
            if not done.wait(2):
                sender.send(b"d")

    thread = threading.Thread(target=update)
    thread.start()
    try:
        n = lib.syscall(299, receiver.fileno(), msgs, 2, 0, c.c_void_p())
    finally:
        done.set()
        thread.join()
    result = n, msgs[7], msgs[15], payload.raw
    expected = (1, 1, 0, b"a\0\0\0") if immediate else (2, 1, 2, b"abc\0")
    assert result == expected, (receiver.type, immediate, result)


for immediate in (True, False):
    with socket.socket() as listener, socket.socket() as sender:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        sender.connect(listener.getsockname())
        with listener.accept()[0] as receiver:
            receive(sender, receiver, immediate)

with socket.socket(type=socket.SOCK_DGRAM) as receiver, socket.socket(type=socket.SOCK_DGRAM) as sender:
    receiver.bind(("127.0.0.1", 0))
    sender.connect(receiver.getsockname())
    receive(sender, receiver, True)

print("batch refresh passed")
