"""Connected Unix sender identity and signal behavior, including restarted sends."""
import ctypes as c
import errno
import os
import select
import signal
import socket
import struct
import sys
import threading
import time


mode = sys.argv[1] if len(sys.argv) > 1 else "direct"
direct = mode in ("direct", "controls")
sandbox = os.uname().release.endswith("-bvisor")
nosig = socket.MSG_NOSIGNAL
now = nosig | socket.MSG_DONTWAIT
lib = c.CDLL(None, use_errno=True)
creds = socket.SCM_CREDENTIALS
level = socket.SOL_SOCKET


def check(receiver, body, pid):
    data, control, flags, _ = receiver.recvmsg(32, socket.CMSG_SPACE(12), socket.MSG_DONTWAIT)
    assert data == body and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
    assert control == [(level, creds, struct.pack("=iII", pid, os.getuid(), os.getgid()))], control


def identities(want_direct):
    for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM, socket.SOCK_SEQPACKET):
        tx, rx = socket.socketpair(type=kind)
        with tx, rx:
            rx.setsockopt(level, socket.SO_PASSCRED, 1)
            for flags in (0, nosig, socket.MSG_DONTWAIT, now):
                assert tx.sendmsg([b"one"], [], flags) == 3
                check(rx, b"one", os.getpid() if want_direct else 0)
            # Multiple iovecs and grants still use the bounded worker.
            assert tx.sendmsg([b"spl", b"it"], [], now) == 5
            check(rx, b"split", 0 if sandbox else os.getpid())
            if sandbox:
                try:
                    tx.sendmsg([b"skip"], [(level, creds, struct.pack("=iII", os.getpid(),
                                                                     os.getuid(), os.getgid()))], now)
                except PermissionError as error:
                    assert error.errno == errno.EPERM
                else:
                    raise AssertionError("explicit credential record accepted")
                assert not select.select([rx], [], [], 0)[0]
            assert tx.sendmsg([b"next"]) == 4
            check(rx, b"next", os.getpid() if want_direct else 0)


def epipe():
    tx, rx = socket.socketpair()
    with tx, rx:
        mask = {signal.SIGPIPE}
        old_mask = signal.pthread_sigmask(signal.SIG_BLOCK, mask)
        old = signal.signal(signal.SIGPIPE, signal.SIG_DFL)
        try:
            rx.close()
            for flags in (nosig, 0):
                try:
                    tx.sendmsg([b"x"], [], flags)
                except BrokenPipeError as error:
                    assert error.errno == errno.EPIPE
                else:
                    raise AssertionError("closed stream write succeeded")
                info = signal.sigtimedwait(mask, 0)
                if flags:
                    assert info is None
                else:
                    assert info and info.si_pid == os.getpid() and info.si_uid == os.getuid(), info
        finally:
            signal.signal(signal.SIGPIPE, old)
            signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)


def interrupted(restart):
    tx, rx = socket.socketpair(type=socket.SOCK_DGRAM)
    with tx, rx:
        rx.setsockopt(level, socket.SO_PASSCRED, 1)
        tx.setsockopt(level, socket.SO_SNDBUF, 4096)
        for count in range(64):
            try:
                tx.send(b"f" * 1024, now)
            except BlockingIOError:
                break
        else:
            raise AssertionError("queue did not fill")
        try:
            tx.sendmsg([b"x"], [], now)
        except BlockingIOError:
            pass
        else:
            raise AssertionError("unexpected room")
        reader, writer = os.pipe()
        child = os.fork()
        if not child:
            os.close(reader)
            signal.signal(signal.SIGUSR1, lambda *_: None)
            signal.siginterrupt(signal.SIGUSR1, not restart)
            body = c.create_string_buffer(b"sent")
            vector = (c.c_uint64 * 2)(c.addressof(body), 4)
            header = (c.c_uint64 * 7)(0, 0, c.addressof(vector), 1, 0, 0, 0)
            os.write(writer, b"r")
            n = lib.sendmsg(tx.fileno(), header, nosig)
            if restart:
                assert n == 4, (n, c.get_errno())
            else:
                assert n == -1 and c.get_errno() == errno.EINTR, (n, c.get_errno())
            os._exit(0)
        os.close(writer)
        assert os.read(reader, 1) == b"r"
        os.close(reader)
        time.sleep(.08)
        os.kill(child, signal.SIGUSR1)
        time.sleep(.04)
        for _ in range(count):
            assert rx.recv(1024, now) == b"f" * 1024
        assert os.waitpid(child, 0) == (child, 0)
        if restart:
            check(rx, b"sent", child)
        assert not select.select([rx], [], [], .01)[0]


if mode == "blocked":
    tx, rx = socket.socketpair(type=socket.SOCK_DGRAM)
    with tx, rx:
        try:
            tx.sendmsg([b"denied"], [], now)
        except PermissionError as error:
            assert error.errno == errno.EACCES
        else:
            raise AssertionError("OCI sendmsg restriction missing")
        assert not select.select([rx], [], [], .01)[0]
else:
    identities(direct)
    if direct:
        epipe()
        interrupted(False)
        interrupted(True)
        if sandbox:
            # A shared table cannot authorize a checked slot. The same
            # calls use the worker even if the peer thread is idle.
            gate = threading.Event()
            thread = threading.Thread(target=gate.wait)
            thread.start()
            try:
                identities(False)
            finally:
                gate.set()
                thread.join()
print("Unix sender checks passed")
