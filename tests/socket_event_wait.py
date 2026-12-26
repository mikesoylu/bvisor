"""A timer or event counter can wake a wait containing a short TCP queue."""
import ctypes
import os
import select
import signal
import socket
import struct
import threading
import time


def exercise(sender, receiver):
    receiver.setsockopt(socket.SOL_SOCKET, socket.SO_RCVLOWAT, 4)
    sender.sendall(b'a')
    lib = ctypes.CDLL(None, use_errno=True)
    timer = lib.timerfd_create(time.CLOCK_MONOTONIC, os.O_CLOEXEC)
    assert timer >= 0, ctypes.get_errno()
    event = os.eventfd(0, os.O_CLOEXEC)
    alias = os.dup(event)
    try:
        poll = select.poll()
        with select.epoll() as ep:
            for target in (receiver, event, alias, timer):
                poll.register(target, select.POLLIN)
                ep.register(target, select.EPOLLIN)
            assert not ep.poll(0)
            def wake():
                time.sleep(.02)
                os.write(alias, struct.pack('=Q', 1))
            for wait in (
                lambda: dict(poll.poll(-1)),
                lambda: dict(ep.poll(1)),
                lambda: dict(ep.poll()),
                lambda: {fd: 1 for fd in select.select([timer, event, alias, receiver], [], [])[0]},
                lambda: {fd: 1 for fd in select.select([timer, event, alias, receiver], [], [], 1)[0]},
            ):
                worker = threading.Thread(target=wake)
                worker.start()
                try:
                    ready = wait()
                    assert ready == {event: select.POLLIN, alias: select.POLLIN}, ready
                finally:
                    worker.join()
                assert os.read(event, 8) == struct.pack('=Q', 1)
                assert not poll.poll(0)
                deadline = (ctypes.c_long * 4)(0, 0, 0, 20000000)
                assert lib.timerfd_settime(timer, 0, deadline, None) == 0
                assert wait() == {timer: select.POLLIN}
                assert os.read(timer, 8) == struct.pack('=Q', 1)
            # Retry the same inherited epoll registrations after an
            # interrupted wait without consuming the stream prefix.
            child = os.fork()
            if child == 0:
                def cancel(*_):
                    raise InterruptedError
                signal.signal(signal.SIGALRM, cancel)
                signal.setitimer(signal.ITIMER_REAL, .05)
                try:
                    ep.poll()
                    os._exit(2)
                except InterruptedError:
                    pass
                finally:
                    signal.setitimer(signal.ITIMER_REAL, 0)
                os.write(event, struct.pack('=Q', 1))
                ready = dict(ep.poll())
                os._exit(0 if ready == {event: select.POLLIN, alias: select.POLLIN} else 3)
            assert os.waitpid(child, 0) == (child, 0)
            assert os.read(event, 8) == struct.pack('=Q', 1)
            sender.sendall(b'bcd')
            assert dict(ep.poll(1)) == {receiver.fileno(): select.EPOLLIN}
            assert receiver.recv(4) == b'abcd'
    finally:
        os.close(alias)
        os.close(event)
        os.close(timer)


for family, host in ((socket.AF_INET, '127.0.0.1'), (socket.AF_INET6, '::1')):
    with socket.socket(family) as listener, socket.socket(family) as client:
        listener.bind((host, 0))
        listener.listen()
        client.connect(listener.getsockname())
        with listener.accept()[0] as peer:
            exercise(client, peer)
print('TCP counter and timer wakeups passed')
