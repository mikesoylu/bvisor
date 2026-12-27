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
direct = mode in ("direct", "controls", "scalar")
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


def identities(want_direct, shared=False):
    for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM, socket.SOCK_SEQPACKET):
        tx, rx = socket.socketpair(type=kind)
        with tx, rx:
            rx.setsockopt(level, socket.SO_PASSCRED, 1)
            for flags in (0, nosig, socket.MSG_DONTWAIT, now):
                assert tx.sendmsg([b"one"], [], flags) == 3
                # Standalone MSG_NOSIGNAL alone also selects the private
                # TCP stop. A sibling could replace this slot. Require
                # the copied sender and check its credentials exactly.
                copied = sandbox and shared and flags == nosig
                check(rx, b"one", os.getpid() if want_direct and not copied else 0)
                if shared:
                    assert tx.send(b"raw", flags) == 3
                    check(rx, b"raw", os.getpid())
            body = memoryview(b"joined")
            assert tx.sendmsg([b"", body[:2], b"", body[2:]], [], now) == 6
            check(rx, b"joined", os.getpid() if want_direct else 0)
            # A private vector can retain its gaps and overlaps. A
            # shared table or restricted vector call still needs a copy.
            vector_pid = os.getpid() if not sandbox or (want_direct and not shared and mode != "scalar") else 0
            for first, second, want in ((body[:2], body[3:], b"joned"),
                                        (body[:3], body[2:], b"joiined"),
                                        (body[4:], body[:2], b"edjo")):
                assert tx.sendmsg([first, second], [], now) == len(want)
                check(rx, want, vector_pid)
            assert tx.sendmsg([b"spl", b"it"], [], now) == 5
            check(rx, b"split", vector_pid)
            if want_direct and not shared and sandbox:
                signals = {signal.SIGPIPE}
                previous = signal.pthread_sigmask(signal.SIG_BLOCK, signals)
                try:
                    # A suppressed SIGPIPE must never become pending.
                    assert tx.sendmsg([body[4:], body[:2]], [], now) == 4
                    check(rx, b"edjo", 0)
                finally:
                    signal.pthread_sigmask(signal.SIG_SETMASK, previous)
            current = (os.getpid(), os.getuid(), os.getgid())
            if want_direct and not shared:
                same = [(level, creds, struct.pack("=iII", *current))]
                assert tx.sendmsg([b"same"], same, now) == 4
                check(rx, b"same", os.getpid())
            if sandbox:
                # An explicit record must name the caller. A worker
                # cannot supply the caller's PID even for exact IDs.
                rejected = [] if want_direct and not shared else [current]
                for field in range(3):
                    different = list(current)
                    different[field] += 1
                    rejected.append(different)
                for record in rejected:
                    try:
                        tx.sendmsg([b"skip"], [(level, creds, struct.pack("=iII", *record))], now)
                    except PermissionError as error:
                        assert error.errno == errno.EPERM
                    else:
                        raise AssertionError(("unexpected credential record", record))
                    assert not select.select([rx], [], [], 0)[0]
            assert tx.sendmsg([b"next"]) == 4
            check(rx, b"next", os.getpid() if want_direct else 0)


def reconnect():
    # Aliases name the same socket. A previous send cannot fix the
    # receiver of the next send after connect changes the destination.
    sender, a, b = [socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) for _ in range(3)]
    with sender, sender.dup() as alias, a, b:
        for rx in (a, b):
            rx.bind(b"")
            rx.setsockopt(level, socket.SO_PASSCRED, 1)
        for tx, rx, other in ((sender, a, b), (alias, b, a), (sender, a, b)):
            tx.connect(rx.getsockname())
            assert sender.sendmsg([b"r"], [], now) == 1
            check(rx, b"r", os.getpid() if direct else 0)
            assert not select.select([other], [], [], .01)[0]
        if "barrier" not in globals():
            return
        sender.setsockopt(level, socket.SO_SNDBUF, 4096)
        for count in range(64):
            try:
                sender.send(b"f" * 1024, now)
            except BlockingIOError:
                break
        else:
            raise AssertionError("queue did not fill")
        reader, writer = os.pipe()
        pid = os.fork()
        if not pid:
            os.close(reader)
            os.write(writer, b"r")
            assert sender.sendmsg([b"pending"], [], nosig) == 7
            os._exit(0)
        os.close(writer)
        assert os.read(reader, 1) == b"r"
        os.close(reader)
        barrier()
        alias.connect(b.getsockname())
        for _ in range(count):
            assert a.recv(1024, now) == b"f" * 1024
        assert os.waitpid(pid, 0) == (pid, 0)
        # The in-flight write sampled the original peer. A later
        # write on the same description observes the new one.
        check(a, b"pending", pid)
        assert sender.sendmsg([b"next"], [], now) == 4
        check(b, b"next", os.getpid())
        assert not select.select([a, b], [], [], .01)[0]


def epipe():
    tx, rx = socket.socketpair()
    with tx, rx:
        mask = {signal.SIGPIPE}
        old_mask = signal.pthread_sigmask(signal.SIG_BLOCK, mask)
        old = signal.signal(signal.SIGPIPE, signal.SIG_DFL)
        try:
            rx.close()
            span = memoryview(b"broken")
            for flags, buffers in ((nosig, [b"x"]), (0, [b"x"]),
                                   (nosig, [span[:3], span[3:]]), (0, [span[:3], span[3:]])):
                try:
                    tx.sendmsg(buffers, [], flags)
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


def interrupted(restart, split, fragmented=False):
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
            body = c.create_string_buffer(b"s....ent" if fragmented else b"sent")
            address = c.addressof(body)
            offset = 5 if fragmented else 1
            parts = (address, 1, 0, 0, address + offset, 3) if split else (address, 4)
            vector = (c.c_uint64 * len(parts))(*parts)
            header = (c.c_uint64 * 7)(0, 0, c.addressof(vector), len(parts) // 2, 0, 0, 0)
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


if "barrier" in globals():
    reconnect()
elif mode == "blocked":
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
    # The parent and child have different address spaces even while
    # both are live. Exercise gaps, overlaps and control messages.
    child = os.fork()
    if child == 0:
        identities(direct)
        os._exit(0)
    assert os.waitpid(child, 0) == (child, 0)
    reconnect()
    if direct:
        epipe()
        for split in (False, True):
            interrupted(False, split)
            interrupted(True, split)
        if mode != "scalar":
            interrupted(False, True, fragmented=True)
            interrupted(True, True, fragmented=True)
        if sandbox:
            # A table shared only within this process can still send
            # unconditionally allowed scalars in the caller. Controls
            # and flags that would require another stop use the worker.
            gate = threading.Event()
            thread = threading.Thread(target=gate.wait)
            thread.start()
            try:
                identities(True, shared=True)
            finally:
                gate.set()
                thread.join()
print("Unix sender checks passed")
