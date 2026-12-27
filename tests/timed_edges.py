"""A timed TCP edge must wait for SO_RCVLOWAT before consuming the registration."""
import ctypes as c
import errno
import select
import signal
import socket
import struct
import threading
import time

lib = c.CDLL(None, use_errno=True)
IN = select.EPOLLIN
ET = select.EPOLLET
ONE = select.EPOLLONESHOT
record = struct.Struct("=IQ")


def wait(nr, ep, duration, mask=None):
    data = (c.c_ubyte * record.size)()
    stamp = c.c_ulong(0xbee0000000000000 | duration)
    if nr == 441:
        stamp = (c.c_long * 2)(duration // 1000, (duration % 1000) * 1_000_000)
        previous = bytes(stamp)
    rc = lib.syscall(nr, ep, data, 1, stamp, mask, c.c_ulong(8))
    if nr == 441:
        assert bytes(stamp) == previous
    if rc < 0:
        return -c.get_errno()
    return record.unpack(data) if rc else None


def exercise(nr, mode, action):
    with socket.socket() as listener, socket.socket() as client, select.epoll() as group:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        client.connect(listener.getsockname())
        with listener.accept()[0] as peer:
            peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVLOWAT, 4)
            group.register(peer, IN | mode)
            ep = group.fileno()
            client.sendall(b"ab")
            if action == "expire":
                start = time.monotonic()
                event = wait(nr, ep, 35)
                elapsed = time.monotonic() - start
                assert event is None and elapsed >= .030, (nr, mode, action, event, elapsed)
                client.sendall(b"cd")
            elif action == "interrupt":
                signal.setitimer(signal.ITIMER_REAL, .04)
                try:
                    event = wait(nr, ep, 1500)
                    assert event == -errno.EINTR, (nr, mode, action, event)
                finally:
                    signal.setitimer(signal.ITIMER_REAL, 0)
                client.sendall(b"cd")
            else:
                def send():
                    time.sleep(.04)
                    if action == "fin":
                        client.shutdown(socket.SHUT_WR)
                    else:
                        client.sendall(b"cd")

                thread = threading.Thread(target=send)
                thread.start()
                start = time.monotonic()
                event = wait(nr, ep, 1500)
                elapsed = time.monotonic() - start
                thread.join()
                assert elapsed >= .025, (nr, mode, action, event, elapsed)
            if action in ("expire", "interrupt"):
                event = wait(nr, ep, 1000)
            assert event and event[0] & IN, (nr, mode, action, event)
            assert wait(nr, ep, 0) is None
            assert peer.recv(4) == (b"ab" if action == "fin" else b"abcd")
            if action == "fin":
                return
            client.sendall(b"efgh")
            if mode & ONE:
                assert wait(nr, ep, 0) is None
                group.modify(peer, IN | mode)
            assert wait(nr, ep, 1000)[0] & IN
            assert peer.recv(4) == b"efgh"


signal.signal(signal.SIGALRM, lambda *_: None)
signal.siginterrupt(signal.SIGALRM, False)
for nr in (441, 232, 281):
    for mode in (ET, ONE, ET | ONE):
        for action in ("expire", "interrupt", "ready", "fin"):
            exercise(nr, mode, action)
print("timed edges passed")
