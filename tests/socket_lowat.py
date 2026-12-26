"""Message thresholds, short reads, deadline expiry and interruption on TCP."""
import signal
import socket
import struct
import threading
import time


def delayed(tx, data):
    def send():
        time.sleep(.03)
        tx.sendall(data)
    thread = threading.Thread(target=send)
    thread.start()
    return thread


def cancel(*_):
    raise InterruptedError


def exercise(tx, rx):
    tx.setsockopt(6, socket.TCP_NODELAY, 1)
    rx.setsockopt(1, socket.SO_RCVTIMEO, struct.pack('ll', 0, 350000))
    with rx.dup() as alias:
        alias.setsockopt(1, socket.SO_RCVLOWAT, 4)
        tx.sendall(b'a')
        assert alias.recvmsg(8, 0, socket.MSG_DONTWAIT | socket.MSG_PEEK)[0] == b'a'
        alias.setblocking(False)
        assert rx.recvfrom(4, socket.MSG_PEEK)[0] == b'a'
        alias.setblocking(True)
        assert rx.recvmsg(1)[0] == b'a'

        for flags in (0, socket.MSG_PEEK, socket.MSG_TRUNC):
            tx.sendall(b'ab')
            thread = delayed(tx, b'cd')
            one, two = bytearray(b'_'), bytearray(b'___')
            try:
                result = alias.recvmsg_into((one, two), 128, flags)
            finally:
                thread.join()
            assert result[0] == 4, result
            assert one + two == (b'____' if flags & socket.MSG_TRUNC else b'abcd')
            if flags & socket.MSG_PEEK:
                assert rx.recvmsg(4)[0] == b'abcd'

        tx.sendall(b'ab')
        thread = delayed(tx, b'cd')
        try:
            assert alias.recvfrom(4)[0] == b'abcd'
        finally:
            thread.join()

        # Scalar recv has no source address. A low alias still needs
        # the same TCP threshold as a copied message or recvfrom.
        for threshold, flags in ((4, 0), (1, socket.MSG_WAITALL)):
            alias.setsockopt(1, socket.SO_RCVLOWAT, threshold)
            tx.sendall(b'12')
            assert alias.recv(4, socket.MSG_PEEK | flags | socket.MSG_DONTWAIT) == b'12'
            thread = delayed(tx, b'34')
            try:
                assert alias.recv(4, socket.MSG_PEEK | flags) == b'1234'
            finally:
                thread.join()
            assert rx.recvmsg(4)[0] == b'1234'
        alias.setsockopt(1, socket.SO_RCVLOWAT, 4)

        # A short request can complete below the socket polling threshold.
        # Check both a single delayed byte and the final WAITALL tail.
        thread = delayed(tx, b'!')
        try:
            assert alias.recvmsg(1)[0] == b'!'
        finally:
            thread.join()
        tx.sendall(b'1234')
        thread = delayed(tx, b'5')
        try:
            assert alias.recvmsg(5, 0, socket.MSG_WAITALL)[0] == b'12345'
        finally:
            thread.join()

        # A short prefix is returned at the receive deadline.
        alias.setsockopt(1, socket.SO_RCVTIMEO, struct.pack('ll', 0, 75000))
        tx.sendall(b'xy')
        start = time.monotonic()
        assert alias.recv(8, socket.MSG_PEEK) == b'xy'
        assert .04 < time.monotonic() - start < 2
        start = time.monotonic()
        assert rx.recvmsg(8)[0] == b'xy'
        assert .04 < time.monotonic() - start < 2
        alias.setsockopt(1, socket.SO_RCVTIMEO, bytes(16))

        # With MSG_PEEK the second arrival must extend the same prefix.
        rx.setsockopt(1, socket.SO_RCVLOWAT, 1)
        tx.sendall(b'ab')
        thread = delayed(tx, b'cd')
        try:
            assert alias.recvmsg(4, 0, socket.MSG_WAITALL | socket.MSG_PEEK)[0] == b'abcd'
        finally:
            thread.join()
        assert rx.recvmsg(4)[0] == b'abcd'

        # Interrupt before reaching the threshold. Nothing was consumed.
        rx.setsockopt(1, socket.SO_RCVLOWAT, 4)
        tx.sendall(b'hi')
        for peek in (lambda: alias.recv(4, socket.MSG_PEEK),
                     lambda: alias.recvmsg(4, 0, socket.MSG_PEEK)):
            previous = signal.signal(signal.SIGALRM, cancel)
            signal.setitimer(signal.ITIMER_REAL, .05)
            try:
                peek()
                raise AssertionError('short message returned before the alarm')
            except InterruptedError:
                pass
            finally:
                signal.setitimer(signal.ITIMER_REAL, 0)
                signal.signal(signal.SIGALRM, previous)
        tx.shutdown(socket.SHUT_WR)
        assert rx.recvmsg(4)[0] == b'hi'
        assert rx.recvmsg(4)[0] == b''


for family, host in ((socket.AF_INET, '127.0.0.1'), (socket.AF_INET6, '::1')):
    with socket.socket(family) as listener, socket.socket(family) as client:
        listener.bind((host, 0))
        listener.listen()
        client.connect(listener.getsockname())
        with listener.accept()[0] as server:
            exercise(client, server)
            exercise(server, client)
print('TCP message thresholds passed')
