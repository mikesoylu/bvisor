"""Blocking sends, cancellation and snapshot lifetime on private streams."""
import ctypes as c
import errno
import fcntl
import sys
import os
import select
import signal
import socket
import struct
import threading
import time

FLAGS = socket.MSG_NOSIGNAL
NOW = FLAGS | socket.MSG_DONTWAIT
scalar = 'scalar' in sys.argv or globals().get('scalar_send', False)


def send(tx, data, flags):
    return tx.send(data, flags) if scalar else tx.sendmsg([data], [], flags)


def fill(tx):
    sent = 0
    for _ in range(64):
        try:
            sent += tx.send(b'f' * 32768, NOW)
        except BlockingIOError:
            # Linux can acknowledge a final in-flight prefix.
            time.sleep(.02 if os.uname().release.endswith('-bvisor') else .12)
            try:
                sent += tx.send(b'f' * 32768, NOW)
            except BlockingIOError:
                assert sent > 0
                return sent
    raise AssertionError('send buffer never filled')


def drain(rx, sent):
    assert rx.recv(sent, socket.MSG_WAITALL) == b'f' * sent


def blocked(tx, flags):
    try:
        if scalar:
            tx.send(b'never sent', flags)
        else:
            tx.sendmsg([b'never', b' sent'], [], flags)
    except BlockingIOError as error:
        assert error.errno == errno.EAGAIN
    else:
        raise AssertionError('sendmsg on a full socket succeeded')


def interrupt(*_):
    raise InterruptedError


def batch(tx, rx):
    # The first header may block. The completion still reports its
    # original byte count and processes the next entry exactly once.
    libc = c.CDLL(None, use_errno=True)
    sent = fill(tx)
    payloads = [c.create_string_buffer(data) for data in (b'batch', b' tail')]
    vectors = [c.create_string_buffer(struct.pack("QQ", c.addressof(buf), 5))
               for buf in payloads]
    messages = c.create_string_buffer(2 * 64)
    for index, vec in enumerate(vectors):
        struct.pack_into("=8Q", messages, 64 * index, 0, 0, c.addressof(vec), 1, 0, 0, 0, 0)

    assert libc.sendmmsg(tx.fileno(), messages, 2, NOW) == -1 and c.get_errno() == errno.EAGAIN

    def later():
        time.sleep(.08)
        if os.uname().release.endswith('-bvisor'):
            payloads[0].value = b'later'
        drain(rx, sent)

    thread = threading.Thread(target=later)
    thread.start()
    try:
        count = libc.sendmmsg(tx.fileno(), messages, 2, FLAGS)
        if count == 1 and tx.family == socket.AF_UNIX:
            assert struct.unpack_from("I", messages, 120) == (0,)
            assert libc.sendmmsg(tx.fileno(), c.byref(messages, 64), 1, FLAGS) == 1
        else:
            assert count == 2, c.get_errno()
    finally:
        thread.join()
    for offset in (56, 120):
        assert struct.unpack_from("I", messages, offset) == (5,)
    assert rx.recv(10, socket.MSG_WAITALL) == b'batch tail'
    assert not select.select([rx], [], [], .02)[0]


def vector_resume(tx, rx, batch=False, alarms=False):
    # Keep the sender's table private. The peer makes room only
    # after a blocking gather with leading and trailing empty iovecs.
    sent = fill(tx)
    pid = os.fork()
    if not pid:
        time.sleep(.008 if alarms else .08)
        drain(rx, sent)
        os._exit(0)
    try:
        if alarms:
            signal.setitimer(signal.ITIMER_REAL, .005, .0008)
        payload = [b"", b"stream", b"", b" bytes", b""]
        if batch:
            libc = c.CDLL(None, use_errno=True)
            parts = [c.create_string_buffer(p) for p in payload]
            vec = c.create_string_buffer(b"".join(struct.pack("=QQ", c.addressof(p), len(p.raw)-1)
                                                 for p in parts))
            header = (c.c_ulong * 8)(0, 0, c.addressof(vec), len(parts), 0, 0, 0, 0xfeed0000aaaaaaaa)
            assert libc.sendmmsg(tx.fileno(), header, 1, FLAGS) == 1, c.get_errno()
            assert header[7] == 0xfeed00000000000c, hex(header[7])
        else:
            assert tx.sendmsg(payload, [], FLAGS) == 12
    finally:
        if alarms:
            signal.setitimer(signal.ITIMER_REAL, 0)
        assert os.waitpid(pid, 0) == (pid, 0)
    assert rx.recv(12, socket.MSG_WAITALL) == b"stream bytes"
    assert not select.select([rx], [], [], .02)[0], rx.recv(128, socket.MSG_PEEK | socket.MSG_DONTWAIT)


def shutdown(tx, rx):
    sent = fill(tx)
    tx.setsockopt(1, socket.SO_SNDTIMEO, struct.pack('ll', 2, 0))

    def later():
        time.sleep(.08)
        tx.shutdown(socket.SHUT_WR)

    thread = threading.Thread(target=later)
    thread.start()
    start = time.monotonic()
    try:
        send(tx, b'not sent', FLAGS)
        raise AssertionError('sendmsg after shutdown succeeded')
    except BrokenPipeError:
        assert .04 <= time.monotonic() - start < 1.5
    finally:
        thread.join()
    drain(rx, sent)
    assert rx.recv(1) == b''


def exercise(tx, rx):
    tx.setsockopt(1, socket.SO_SNDBUF, 4096)
    sent = fill(tx)
    blocked(tx, NOW)
    tx.setblocking(False)
    blocked(tx, FLAGS)
    tx.setblocking(True)
    tx.setsockopt(1, socket.SO_SNDTIMEO, struct.pack('ll', 0, 80000))
    start = time.monotonic()
    blocked(tx, FLAGS)
    assert .045 <= time.monotonic() - start < 3
    tx.setsockopt(1, socket.SO_SNDTIMEO, bytes(16))

    # An interrupted syscall must not transmit delayed bytes when the
    # receiver finally drains the queue.
    previous = signal.signal(signal.SIGALRM, interrupt)
    signal.setitimer(signal.ITIMER_REAL, .05)
    try:
        send(tx, b'canceled', FLAGS)
    except InterruptedError:
        pass
    else:
        raise AssertionError('signal did not interrupt blocked sendmsg')
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
    if not scalar and tx.family in (socket.AF_INET, socket.AF_INET6):
        # The socket is still full. Neither an immediate EAGAIN nor an
        # interrupted batch can publish a length or send anything later.
        libc = c.CDLL(None, use_errno=True)
        value = c.create_string_buffer(b"discard")
        vec = (c.c_ulong * 2)(c.addressof(value), 7)
        header = (c.c_ulong * 8)(0, 0, c.addressof(vec), 1, 0, 0, 0, 0xfeed0000aaaaaaaa)
        assert libc.sendmmsg(tx.fileno(), header, 1, NOW) == -1 and c.get_errno() == errno.EAGAIN
        previous = signal.signal(signal.SIGALRM, lambda *_: None)
        signal.setitimer(signal.ITIMER_REAL, .05)
        try:
            assert libc.sendmmsg(tx.fileno(), header, 1, FLAGS) == -1 and c.get_errno() == errno.EINTR
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)
        assert header[7] == 0xfeed0000aaaaaaaa
    drain(rx, sent)
    assert not select.select([rx], [], [], .03)[0]

    sent = fill(tx)
    if scalar and tx.family == socket.AF_INET:
        alias = fcntl.fcntl(tx, fcntl.F_DUPFD_CLOEXEC, 520)
    else:
        alias = os.open('/dev/null', os.O_RDWR)
        os.dup2(tx.fileno(), alias)
    data = bytearray(b'original')
    completed = []

    def release():
        time.sleep(.08)
        # The issued request must still target the original stream.
        if 'snapshot' in sys.argv or (not scalar and os.uname().release.endswith('-bvisor')):
            data[:] = b'replaced'
        other = os.open('/dev/null', os.O_RDWR)
        os.dup2(other, alias)
        os.close(other)
        drain(rx, sent)
        completed.append(True)

    with socket.socket(fileno=alias) as shared:
        thread = threading.Thread(target=release)
        thread.start()
        try:
            if scalar:
                assert shared.send(data, FLAGS) == len(data)
            else:
                assert shared.sendmsg([data, b' bytes'], [], FLAGS) == 14
        finally:
            thread.join()
        assert completed and os.write(alias, b'later') == 5
    wanted = b'original' if scalar else b'original bytes'
    assert rx.recv(len(wanted), socket.MSG_WAITALL) == wanted
    assert not select.select([rx], [], [], .02)[0]


def sequenced():
    # A zero-length record still needs queue space and carries credentials.
    left, right = socket.socketpair(type=socket.SOCK_SEQPACKET)
    with left, right:
        left.setsockopt(1, socket.SO_SNDBUF, 4096)
        right.setsockopt(1, socket.SO_PASSCRED, 1)
        left.setsockopt(1, socket.SO_SNDTIMEO, struct.pack('ll', 2, 0))
        for payload, flags in ((b'', FLAGS), (b'message', FLAGS), (b'', 0), (b'message', 0)):
            filler = b'f' * 1024
            for count in range(64):
                try:
                    assert left.send(filler, NOW) == len(filler)
                except BlockingIOError:
                    break
            else:
                raise AssertionError('queue did not fill')
            assert count
            blocked(left, NOW)

            def release():
                time.sleep(.08)
                for _ in range(count):
                    assert right.recv(len(filler), socket.MSG_DONTWAIT) == filler

            thread = threading.Thread(target=release)
            thread.start()
            try:
                assert left.sendmsg([payload], [], flags) == len(payload)
            finally:
                thread.join()
            data, info, output_flags, _ = right.recvmsg(64, socket.CMSG_SPACE(12), socket.MSG_DONTWAIT)
            assert data == payload and not output_flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
            # The draining thread holds the table during sendmsg. A
            # second stop would be needed for MSG_NOSIGNAL alone.
            copied = flags == FLAGS and os.uname().release.endswith('-bvisor')
            expected = os.getpid() if globals().get('original_sender', True) and not copied else 0
            cred = struct.pack('iII', expected, os.getuid(), os.getgid())
            assert info == [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS, cred)], info
            assert not select.select([right], [], [], .02)[0]


if 'barrier' in globals():
    # No image can safely replay a pending write using a new copy of
    # the caller's header. Interrupt it after the failed checkpoint.
    with socket.socket() as listener, socket.socket() as client:
        listener.setsockopt(1, socket.SO_RCVBUF, 4096)
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        client.connect(listener.getsockname())
        with listener.accept()[0] as server:
            client.setsockopt(1, socket.SO_SNDBUF, 4096)
            sent = fill(client)
            signal.signal(signal.SIGUSR1, interrupt)
            os.write(1, b'ready\n')
            try:
                send(client, b'pending', FLAGS)
            except InterruptedError:
                pass
            else:
                raise AssertionError('blocked write was resumed')
            drain(server, sent)
            assert not select.select([server], [], [], .03)[0]
            os.write(1, b'canceled\n')
elif 'receipt_rounds' in globals():
    # Interrupt a full socket while its peer makes room. A restart
    # before the first byte may retry. After that it must never replay.
    signal.signal(signal.SIGALRM, lambda *_: None)
    signal.siginterrupt(signal.SIGALRM, False)
    with socket.socket() as listener, socket.socket() as client:
        listener.setsockopt(1, socket.SO_RCVBUF, 4096)
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        client.connect(listener.getsockname())
        with listener.accept()[0] as server:
            for _ in range(receipt_rounds):
                for batch_call in (False, True):
                    vector_resume(client, server, batch=batch_call, alarms=True)
    print("stream receipts passed")
elif 'unix_stream' in globals():
    left, right = socket.socketpair()
    with left, right:
        exercise(left, right)
        exercise(right, left)
        batch(left, right)
        shutdown(right, left)
    sequenced()
    print('Unix send waits passed')
else:
    for family, host in ((2, '127.0.0.1'), (10, '::1')):
        with socket.socket(family) as listener, socket.socket(family) as client:
            listener.setsockopt(1, socket.SO_RCVBUF, 4096)
            client.setsockopt(1, socket.SO_RCVBUF, 4096)
            listener.bind((host, 0))
            listener.listen()
            client.connect(listener.getsockname())
            with listener.accept()[0] as server:
                exercise(client, server)
                exercise(server, client)
                if not scalar:
                    vector_resume(client, server)
                    vector_resume(client, server, batch=True)
                    batch(client, server)
                shutdown(server, client)
    print('TCP send waits passed')
