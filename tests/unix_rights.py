"""Unix descriptor transfers across blocking sends, cancellation and exit."""
import array
import os
import select
import signal
import socket
import struct
import threading
import time

FILLER = b'f' * 1024
NOW = socket.MSG_DONTWAIT


def fill(tx):
    tx.setsockopt(1, socket.SO_SNDBUF, 4096)
    tx.setsockopt(1, socket.SO_SNDTIMEO, struct.pack('ll', 3, 0))
    for n in range(64):
        try:
            assert tx.send(FILLER, NOW) == len(FILLER)
        except BlockingIOError:
            assert n > 0
            return n
    raise AssertionError('queue did not fill')


def drain(rx, count):
    for _ in range(count):
        assert rx.recv(len(FILLER), NOW) == FILLER


def rights(*fds):
    return [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', fds))]


def transfer(kind):
    tx, rx = socket.socketpair(type=kind)
    with tx, rx:
        rx.setsockopt(1, socket.SO_PASSCRED, 1)
        count = fill(tx)
        file = os.memfd_create("payload")
        os.write(file, b"original")
        null = os.open("/dev/null", os.O_RDONLY)
        reader, writer = os.pipe()
        os.write(writer, b"pipe")
        os.close(writer)
        control = rights(file, null, reader, file)
        try:
            tx.sendmsg([b'never'], control, NOW)
        except BlockingIOError:
            pass
        else:
            raise AssertionError('nonblocking grant unexpectedly sent')

        def release():
            time.sleep(.08)
            os.dup2(null, file)
            os.dup2(null, reader)
            drain(rx, count)

        thread = threading.Thread(target=release)
        thread.start()
        try:
            assert tx.sendmsg([b'gr', b'ant'], control) == 5
        finally:
            thread.join()
        for fd in (file, null, reader):
            os.close(fd)
        data, info, flags, _ = rx.recvmsg(8, socket.CMSG_SPACE(16) + socket.CMSG_SPACE(12), NOW)
        assert data == b'grant' and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
        assert len(info) == 2 and all(level == socket.SOL_SOCKET for level, _, _ in info)
        controls = {key: value for _, key, value in info}
        pid = 0 if os.uname().release.endswith('-bvisor') else os.getpid()
        assert struct.unpack('iII', controls[socket.SCM_CREDENTIALS]) == (pid, os.getuid(), os.getgid())
        received = struct.unpack('4i', controls[socket.SCM_RIGHTS])
        assert os.pread(received[0], 8, 0) == os.pread(received[3], 8, 0) == b'original'
        assert os.read(received[1], 1) == b''
        assert os.read(received[2], 4) == b'pipe'
        for fd in received:
            os.close(fd)
        assert not select.select([rx], [], [], .02)[0]


def interrupted(*_):
    raise InterruptedError


def cancel(kind, event):
    tx, rx = socket.socketpair(type=kind)
    with tx, rx:
        count = fill(tx)
        reader, grant_write = os.pipe()
        grant_read, writer = os.pipe()
        control = rights(grant_read, grant_write)
        if event == 'exit':
            ready, tell = os.pipe()
            child = os.fork()
            if child == 0:
                os.write(tell, b'!')
                tx.sendmsg([b'blocked'], control)
                os._exit(1)
            os.close(tell)
            assert os.read(ready, 1) == b'!'
            os.close(ready)
            time.sleep(.08)
            os.kill(child, signal.SIGKILL)
            assert os.waitpid(child, 0) == (child, signal.SIGKILL)
        elif event == 'signal':
            signal.signal(signal.SIGALRM, interrupted)
            signal.setitimer(signal.ITIMER_REAL, .08)
            try:
                tx.sendmsg([b'blocked'], control)
            except InterruptedError:
                pass
            else:
                raise AssertionError('cancelled grant sent')
        else:
            tx.setsockopt(1, socket.SO_SNDTIMEO, struct.pack('ll', 0, 80000))
            start = time.monotonic()
            try:
                tx.sendmsg([b'blocked'], control)
            except BlockingIOError:
                assert .05 < time.monotonic() - start < 2
            else:
                raise AssertionError('timed-out grant sent')
        os.close(grant_write)
        os.close(grant_read)
        # The retained copies must disappear without waiting for a drain.
        assert select.select([reader], [], [], 1)[0] == [reader]
        assert os.read(reader, 1) == b''
        poll = select.poll()
        poll.register(writer, select.POLLERR)
        assert poll.poll(1000) == [(writer, select.POLLERR)]
        old = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGPIPE})
        before = signal.signal(signal.SIGPIPE, signal.SIG_DFL)
        try:
            os.write(writer, b'!')
        except BrokenPipeError:
            notice = signal.sigtimedwait({signal.SIGPIPE}, 1)
            assert notice is not None and notice.si_signo == signal.SIGPIPE, notice
        else:
            raise AssertionError('retained read end survived cancellation')
        finally:
            signal.signal(signal.SIGPIPE, before)
            signal.pthread_sigmask(signal.SIG_SETMASK, old)
        os.close(reader)
        os.close(writer)
        drain(rx, count)
        assert not select.select([rx], [], [], .02)[0]


for kind in (socket.SOCK_STREAM, socket.SOCK_SEQPACKET):
    transfer(kind)
    for event in ('timeout', 'signal', 'exit'):
        cancel(kind, event)
print('Unix descriptor waits passed')
