"""Linux x86-64 native AIO ABI tests shared by Linux, runsc and bvisor."""
import ctypes as c
import errno
import os
import resource
import select
import struct
import sys
import tempfile
import threading
import time

lib = c.CDLL(None, use_errno=True)
lib.syscall.restype = c.c_long
word = c.c_ulong
addr = c.addressof


def call(nr, *args, error=None):
    c.set_errno(0)
    result = lib.syscall(nr, *(word(arg) for arg in args))
    if error is not None:
        assert (result, c.get_errno()) == (-1, error), (nr, args, result, c.get_errno())
    else:
        assert result >= 0, (nr, args, c.get_errno())
    return result


def setup(depth=8):
    out = word()
    assert call(206, depth, addr(out)) == 0
    assert out.value
    return out.value


def block(fd, op, buf=0, size=0, offset=0, tag=7, reserved=0, flags=0, rw_flags=0, resfd=0):
    return c.create_string_buffer(struct.pack('<QIIHhIQQQQII', tag, 0, rw_flags, op, 0,
                                             fd, buf, size, offset, reserved, flags, resfd), 64)


def submit(ctx, *requests, error=None):
    ptrs = (word * len(requests))(*(addr(r) for r in requests))
    return call(209, ctx, len(ptrs), addr(ptrs), error=error)


def get(ctx, minimum, capacity=8, timeout=(2, 0), error=None):
    stamp = (word * 2)(*timeout) if timeout is not None else None
    events = c.create_string_buffer(capacity * 32)
    n = call(208, ctx, minimum, capacity, addr(events), addr(stamp) if stamp is not None else 0,
             error=error)
    if error is None:
        return [struct.unpack_from('<QQqq', events, i * 32) for i in range(n)]


def exchange(ctx, op, result, tag=7):
    assert submit(ctx, op) == 1
    assert get(ctx, 1) == [(tag, addr(op), result, 0)]


def common(fd):
    ctx = setup()
    other = setup()
    assert ctx != other
    try:
        assert get(ctx, 0, timeout=None) == []
        assert get(ctx, 1, timeout=(0, 0)) == []
        started = time.monotonic()
        assert get(ctx, 1, timeout=(0, 10_000_000)) == []
        assert time.monotonic() - started >= .006
        get(ctx, 2, capacity=1, error=errno.EINVAL)
        nonzero = word(ctx)
        call(206, 1, addr(nonzero), error=errno.EINVAL)
        call(209, ctx, 1, 0, error=errno.EFAULT)
        call(209, ctx, 0, 0)
        submit(ctx, block(fd, 0, reserved=1), error=errno.EINVAL)
        submit(ctx, block(0x7ffffffe, 0), error=errno.EBADF)
        submit(ctx, block(fd, 0, offset=2**64 - 1), error=errno.EINVAL)

        msg = c.create_string_buffer(b'abcdefgh')
        tag = 0xf112233445566778
        exchange(ctx, block(fd, 1, addr(msg), 8, 4, tag), 8, tag)
        assert os.pread(fd, 12, 0) == bytes(4) + b'abcdefgh'
        part = c.create_string_buffer(5)
        exchange(ctx, block(fd, 0, addr(part), 5, 9), 3)
        assert part.raw == b'fgh\0\0'
        vec = (word * 6)(addr(msg) + 5, 3, 0, 0, addr(msg), 3)
        exchange(ctx, block(fd, 8, addr(vec), 3, 1), 6)
        assert os.pread(fd, 7, 0) == b'\0fghabc'
        dest = c.create_string_buffer(8)
        vec = (word * 4)(addr(dest) + 5, 3, addr(dest), 5)
        exchange(ctx, block(fd, 7, addr(vec), 2, 1), 8)
        assert dest.raw == b'abcdefgh'
        assert os.lseek(fd, 0, 1) == 0
        first = block(fd, 2, tag=56)
        second = block(fd, 3, tag=57)
        assert submit(ctx, first, second) == 2
        assert get(other, 0) == []
        assert sorted(get(ctx, 2)) == [(56, addr(first), 0, 0), (57, addr(second), 0, 0)]
        assert submit(ctx, first, block(fd, 0, reserved=1)) == 1
        assert get(ctx, 1) == [(56, addr(first), 0, 0)]

        event = os.eventfd(0, os.EFD_NONBLOCK)
        try:
            req = block(fd, 0, addr(part), 3, 9, tag=58, flags=1, resfd=event)
            submit(ctx, block(fd, 0, flags=1, resfd=fd), error=errno.EINVAL)
            submit(ctx, block(fd, 0, flags=1, resfd=0xffffffff), error=errno.EBADF)
            assert submit(ctx, req) == 1
            assert select.select([event], [], [], 2)[0]
            assert os.eventfd_read(event) == 1
            assert get(ctx, 0) == [(58, addr(req), 3, 0)]
            assert part.raw == b'fgh\0\0'
        finally:
            os.close(event)

        results = []
        th = threading.Thread(target=lambda: results.extend(get(ctx, 1)))
        th.start()
        time.sleep(.015)
        assert submit(ctx, second) == 1
        th.join(4)
        assert not th.is_alive() and results == [(57, addr(second), 0, 0)], results
    finally:
        call(207, ctx)
        call(207, other)
    call(207, ctx, error=errno.EINVAL)


def polling(fd, guest):
    ctx = setup(2)
    rd, wr = os.pipe()
    event = os.eventfd(0, os.EFD_NONBLOCK)
    counter = os.eventfd(0, os.EFD_NONBLOCK)
    try:
        sync = block(fd, 5, select.POLLIN | select.POLLOUT)
        exchange(ctx, sync, select.POLLIN | select.POLLOUT)
        call(210, ctx, addr(sync), 0, error=errno.EINVAL)
        call(210, ctx, 0, 0, error=errno.EFAULT)
        submit(ctx, block(event, 5, 65536), error=errno.EINVAL)
        submit(ctx, block(event, 5, 1, offset=1), error=errno.EINVAL)
        submit(ctx, block(event, 5, 1, size=1), error=errno.EINVAL)

        a = block(rd, 5, select.POLLIN, flags=1, resfd=counter, tag=41)
        b = block(event, 5, select.POLLIN, flags=1, resfd=counter, tag=42)
        c.c_uint.from_buffer(a, 8).value = 1234
        assert submit(ctx, a, b) == 2
        assert c.c_uint.from_buffer(a, 8).value == 0
        assert get(ctx, 0) == []
        if guest:
            submit(ctx, sync, error=errno.EAGAIN)
        c.c_uint.from_buffer(a, 8).value = 1
        call(210, ctx, addr(a), 0, error=errno.EINVAL)
        c.c_uint.from_buffer(a, 8).value = 0
        call(210, ctx, addr(a), 0, error=errno.EINPROGRESS)
        assert get(ctx, 1) == [(41, addr(a), 0, 0)]
        call(210, ctx, addr(a), 0, error=errno.EINVAL)
        assert os.eventfd_read(counter) == 1
        assert submit(ctx, a) == 1
        # Replace the guest fd number while both subscriptions are active.
        os.dup2(event, rd)
        os.write(wr, b'x')
        assert get(ctx, 1) == [(41, addr(a), select.POLLIN | select.POLLRDNORM, 0)]
        assert os.eventfd_read(counter) == 1
        os.eventfd_write(event, 9)
        sig = (word * 2)(0, 8)
        out = (word * 4)()
        timeout = (word * 2)(1, 0)
        assert call(333, ctx, 1, 1, addr(out), addr(timeout), addr(sig)) == 1
        assert list(out) == [42, addr(b), select.POLLIN, 0]
        assert os.eventfd_read(event) == 9 and os.eventfd_read(counter) == 1
        assert call(333, ctx, 0, 1, addr(out), 0, 0) == 0
        call(333, ctx, 0, 1, addr(out), 0, 1, error=errno.EFAULT)
        if guest:
            sig[0] = addr(out)
            call(333, ctx, 1, 1, addr(out), addr(timeout), addr(sig), error=errno.EOPNOTSUPP)
            sig[1] = 4
            call(333, ctx, 0, 1, addr(out), 0, addr(sig), error=errno.EINVAL)
        # Destroy a context with a pending poll. All pins must be released.
        assert submit(ctx, b) == 1
    finally:
        call(207, ctx)
        for n in (rd, wr, event, counter):
            os.close(n)


def policy(fd):
    ctx = setup(2)
    get(ctx, 1, timeout=(0, 10**9), error=errno.EINVAL)
    for depth in (0, 4097, 2**32 - 1):
        out = word()
        call(206, depth, addr(out), error=errno.EINVAL if depth == 0 else errno.EAGAIN)
    call(206, 1, 0, error=errno.EFAULT)
    submit(ctx, block(fd, 0, size=65537), error=errno.EINVAL)
    submit(ctx, block(fd, 7, size=65), error=errno.EINVAL)
    submit(ctx, block(fd, 0, flags=2), error=errno.EOPNOTSUPP)
    for flags in (0, os.EFD_NONBLOCK, os.EFD_SEMAPHORE):
        event = os.eventfd(0, flags)
        try:
            bad = block(fd, 0, 1, 1, flags=1, resfd=event)
            sync = block(fd, 3, flags=1, resfd=event)
            assert submit(ctx, bad, sync) == 2
            assert get(ctx, 2) == [(7, addr(bad), -errno.EFAULT, 0), (7, addr(sync), 0, 0)]
            assert select.select([event], [], [], 1)[0]
            if flags & os.EFD_SEMAPHORE:
                assert os.eventfd_read(event) == 1
                assert select.select([event], [], [], 1)[0] and os.eventfd_read(event) == 1
            else:
                assert os.eventfd_read(event) == 2
                os.eventfd_write(event, 2**64 - 2)
                exchange(ctx, sync, 0)
                assert os.eventfd_read(event) == 2**64 - 2
            exchange(ctx, sync, 0)
            assert select.select([event], [], [], 1)[0] and os.eventfd_read(event) == 1
        finally:
            os.close(event)
    submit(ctx, block(fd, 1, rw_flags=1), error=errno.EOPNOTSUPP)
    submit(ctx, block(fd, 99), error=errno.EINVAL)
    with open('/dev/null', 'rb') as dev:
        submit(ctx, block(dev.fileno(), 0), error=errno.EOPNOTSUPP)
    write = block(fd, 1, 0, 1)
    exchange(ctx, write, -errno.EFAULT)
    exchange(ctx, block(fd, 0, 1, 1), -errno.EFAULT)
    a, b = block(fd, 2, tag=20), block(fd, 3, tag=21)
    assert submit(ctx, a, b, b) == 2
    submit(ctx, a, error=errno.EAGAIN)
    call(208, ctx, 1, 2, 0, 0, error=errno.EFAULT)
    assert get(ctx, 1, capacity=1) == [(20, addr(a), 0, 0)]
    assert submit(ctx, a) == 1
    assert get(ctx, 2) == [(21, addr(b), 0, 0), (20, addr(a), 0, 0)]
    old = resource.getrlimit(resource.RLIMIT_FSIZE)
    msg = c.create_string_buffer(b'ABCD')
    try:
        resource.setrlimit(resource.RLIMIT_FSIZE, (14, old[1]))
        exchange(ctx, block(fd, 1, addr(msg), 4, 12), 2)
        exchange(ctx, block(fd, 1, addr(msg), 4, 14), -errno.EFBIG)
        assert os.fstat(fd).st_size == 14 and os.pread(fd, 2, 12) == b'AB'
    finally:
        resource.setrlimit(resource.RLIMIT_FSIZE, old)

    pid = os.fork()
    if pid == 0:
        call(207, ctx, error=errno.EINVAL)
        child = setup()
        call(207, child)
        os._exit(0)
    assert os.waitpid(pid, 0) == (pid, 0)
    exchange(ctx, block(fd, 2), 0)
    results = []
    t = threading.Thread(target=lambda: results.append(get(ctx, 1, timeout=None, error=errno.EINVAL)))
    t.start()
    time.sleep(.015)
    call(207, ctx)
    t.join(3)
    assert results == [None]
    # Test the installed libaio wrapper when the guest root provides it.
    for so in ('libaio.so.1t64', 'libaio.so.1'):
        try:
            aio = c.CDLL(so)
        except OSError:
            continue
        handle = word()
        assert aio.io_setup(2, c.byref(handle)) == 0
        events = (word * 4)()
        timeout = (word * 2)()
        assert aio.io_getevents(handle, 0, 1, events, timeout) == 0
        assert submit(handle.value, a) == 1
        assert aio.io_getevents(handle, 1, 1, events, timeout) == 1
        assert list(events) == [20, addr(a), 0, 0]
        assert aio.io_destroy(handle) == 0
        break


def main():
    with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
        with open(tmp + '/data', 'w+b') as file:
            common(file.fileno())
    fd = os.memfd_create("aio")
    try:
        common(fd)
        if sys.argv[1:] in (['guest'], ['linux']):
            polling(fd, sys.argv[1:] == ['guest'])
        if sys.argv[1:] == ['guest']:
            policy(fd)
    finally:
        os.close(fd)


if __name__ == '__main__':
    main()
