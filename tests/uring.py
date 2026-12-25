"""Run inside a guest with --iouring. Test Linux's single-mmap ring layout."""
import ctypes as c
import errno
import fcntl
import mmap
import os
import select
import struct
import sys
import threading
import time


lib = c.CDLL(None, use_errno=True)
lib.syscall.restype = c.c_long
word = c.c_ulong
addr = c.addressof
PARAMS = c.c_uint32 * 30


def syscall(nr, *args, error=None):
    c.set_errno(0)
    rc = lib.syscall(nr, *(word(arg) for arg in args))
    if error is not None:
        assert (rc, c.get_errno()) == (-1, error), (nr, args, rc, c.get_errno())
    else:
        assert rc >= 0, (nr, args, c.get_errno())
    return rc


CQSIZE, CLAMP, DISABLED = 8, 16, 64
SQE128, CQE32, NO_SQARRAY = 1024, 2048, 65536


class Ring:
    def __init__(self, count, flags=0, cq=0):
        p = PARAMS()
        p[1], p[2] = cq, flags
        self.fd = syscall(425, count, addr(p))
        assert not os.get_inheritable(self.fd)
        self.size, self.capacity = p[:2]
        self.features = p[5]
        assert self.size == 1 << (count - 1).bit_length()
        capacity = 1 << (cq - 1).bit_length() if flags & CQSIZE else self.size * 2
        assert self.capacity == capacity and p[5] & 1 and p[2] == flags
        self.indirect = not flags & NO_SQARRAY
        self.stride = 128 if flags & SQE128 else 64
        self.item = 32 if flags & CQE32 else 16
        self.sq = p[10:17]
        self.cq = p[20:27]
        span = max(self.sq[6] + 4 * self.size, self.cq[5] + self.item * self.capacity)
        self.ring = mmap.mmap(self.fd, span, flags=mmap.MAP_SHARED, trackfd=False)
        self.entries = mmap.mmap(self.fd, self.stride * self.size, flags=mmap.MAP_SHARED,
                                 offset=0x10000000, trackfd=False)
        for layout, n in ((self.sq, self.size), (self.cq, self.capacity)):
            assert [self.read(off) for off in layout[:4]] == [0, 0, n - 1, n]

    def close(self):
        self.entries.close()
        self.ring.close()
        os.close(self.fd)

    def read(self, offset):
        return struct.unpack_from('<I', self.ring, offset)[0]

    def put(self, offset, value):
        struct.pack_into('<I', self.ring, offset, value)

    def push(self, opcode, tag, fd=-1, offset=0, buf=0, length=0, flags=0, index=None, op_flags=0,
             buf_index=0, file_index=0, addr3=0, ioprio=0):
        tail = self.read(self.sq[1])
        position = tail % self.size
        if index is None:
            index = position
        if index < self.size:
            struct.pack_into('<BBHiQQIIQH2xIQ8x', self.entries, index * self.stride, opcode, flags, ioprio, fd,
                             offset, buf, length, op_flags, tag, buf_index, file_index, addr3)
        if self.indirect:
            self.put(self.sq[6] + position * 4, index)
        else:
            assert index == position
        self.put(self.sq[1], tail + 1)

    def submit(self, count, minimum=0, error=None):
        return syscall(426, self.fd, count, minimum, int(minimum > 0), 0, 8, error=error)

    def pop(self):
        head = self.read(self.cq[0])
        assert self.read(self.cq[1]) != head, "completion queue empty"
        offset = self.cq[5] + head % self.capacity * self.item
        result = struct.unpack_from('<QiI', self.ring, offset)
        if self.item == 32:
            assert self.ring[offset+16:offset+32] == bytes(16)
        self.put(self.cq[0], head + 1)
        return result


def register_rules(fd, rules, error=None):
    data = c.create_string_buffer(b"".join(struct.pack("<HB13x", kind, value) for kind, value in rules))
    return syscall(427, fd, 11, addr(data), len(rules), error=error)


def layouts(guest):
    params = PARAMS()
    params[2] = CQSIZE
    for bad in (0, 2):
        params[1] = bad
        syscall(425, 4, addr(params), error=errno.EINVAL)
    if guest:
        params[1] = 5000
        syscall(425, 2048, addr(params), error=errno.EINVAL)
        params[2] |= CLAMP
        fd = syscall(425, 2048, addr(params))
        assert params[:2] == [1024, 2048]
        os.close(fd)

    for options in (CQSIZE, SQE128, CQE32, NO_SQARRAY, NO_SQARRAY | SQE128 | CQE32 | CQSIZE):
        ring = Ring(5, options, 7)
        try:
            if not ring.indirect:
                assert ring.sq[6] == 0
            for start in range(0, 128, ring.size):
                for i in range(ring.size):
                    ring.push(0, start+i, index=ring.size-1-i if ring.indirect else i)
                assert ring.submit(ring.size, ring.size) == ring.size
                for i in range(ring.size):
                    assert ring.pop() == (start+i, 0, 0)
            syscall(427, ring.fd, 12, 0, 0, error=errno.EBADFD)
            register_rules(ring.fd, [(1, 0)], error=errno.EBADFD)
        finally:
            ring.close()

    # Cross the end of both a small and a larger index array. Every
    # selected entry is valid except the final index before the wrap.
    if guest:
        for count, flags in ((8, 0), (16, SQE128 | CQE32), (64, 0), (128, CQE32)):
            ring = Ring(count, flags)
            try:
                done = 0
                while done < count - 2:
                    n = min(32, count - 2 - done)
                    for i in range(n):
                        ring.push(0, done + i)
                    assert ring.submit(n, n) == n
                    for i in range(n):
                        assert ring.pop() == (done + i, 0, 0)
                    done += n
                for i, index in enumerate((count - 1, 0xffffffff, 2, 0, 1)):
                    ring.push(0, 900 + i, index=index)
                assert ring.submit(5, 4) == 5
                assert ring.read(ring.sq[0]) == count + 3 and ring.read(ring.sq[5]) == 1
                assert [ring.pop() for _ in range(4)] == [(i, 0, 0) for i in (900, 902, 903, 904)]
            finally:
                ring.close()

    ring = Ring(2, DISABLED | CQE32 | SQE128 | NO_SQARRAY | CQSIZE, 9)
    try:
        ring.push(0, 89)
        ring.submit(1, error=errno.EBADFD)
        register_rules(ring.fd, [(1, 0), (1, 255)], error=errno.EINVAL)
        register_rules(ring.fd, [(1, 0), (0, 8)])
        register_rules(ring.fd, [(1, 22)], error=errno.EBUSY)
        syscall(427, ring.fd, 12, 1, 0, error=errno.EINVAL)
        syscall(427, ring.fd, 12, 0, 0)
        assert ring.submit(1, 1) == 1 and ring.pop() == (89, 0, 0)
        ring.push(22, 90)
        assert ring.submit(1, 1) == 1 and ring.pop() == (90, -errno.EACCES, 0)
        syscall(427, ring.fd, 5, 0, 0, error=errno.EACCES)
        syscall(427, ring.fd, 12, 0, 0, error=errno.EACCES)
        probe = c.create_string_buffer(16 + 8 * 24)
        syscall(427, ring.fd, 8, addr(probe), 24)
    finally:
        ring.close()

    ring = Ring(4, DISABLED)
    fd = os.memfd_create("fixed-only")
    try:
        os.write(fd, b"abc")
        register_rules(ring.fd, [(1, 22), (3, 1)])
        # Registration restrictions take effect only at enable.
        pins = c.c_int(fd)
        syscall(427, ring.fd, 2, addr(pins), 1)
        syscall(427, ring.fd, 12, 0, 0)
        data = c.create_string_buffer(4)
        ring.push(22, 91, fd, 0, addr(data), 3)
        assert ring.submit(1, 1) == 1 and ring.pop() == (91, -errno.EACCES, 0)
        assert not data.value
        ring.push(22, 92, 0, 0, addr(data), 3, flags=1)
        assert ring.submit(1, 1) == 1 and ring.pop() == (92, 3, 0)
        assert data.value == b"abc"
    finally:
        os.close(fd)
        ring.close()


def ring_indices(guest):
    """Registered ring numbers are per thread, even if the fd table is shared."""
    control, ring = Ring(2), Ring(2)
    flags, high = 16, 1 << 31
    regular = os.memfd_create("ordinary")
    auto = 0xffffffff

    def change(fd, op, items, error=None):
        records = (word * (len(items) * 2))(*(v for item in items for v in item))
        n = syscall(427, fd, op, addr(records), len(items), error=error)
        return n, list(records)[::2]

    def enter(index, count=0, error=None):
        return syscall(426, index, count, count, flags | bool(count), 0, 8, error=error)

    try:
        if not ring.features & 8192:
            assert guest
            change(control.fd, 20, [(auto, ring.fd)], errno.EINVAL)
            enter(0, error=errno.EINVAL)
            return False
        enter(0, error=errno.EBADF)
        enter(16, error=errno.EINVAL)
        syscall(427, ring.fd, 20, 0, 1, error=errno.EFAULT)
        syscall(427, ring.fd, 20, 0, 17, error=errno.EINVAL)
        change(control.fd, 20, [(auto, regular)], errno.EOPNOTSUPP)
        change(control.fd, 20, [(auto, -1)], errno.EBADF)
        change(control.fd, 20, [(16, ring.fd)], errno.EINVAL)
        change(control.fd, 20, [(1 << 32, ring.fd)], errno.EINVAL)
        assert change(control.fd, 20, [(5, ring.fd), (auto, control.fd), (auto, ring.fd)]) == (3, [5, 0, 1])
        assert change(0, high | 20, [(2, ring.fd), (5, ring.fd), (3, ring.fd)])[0] == 1
        enter(3, error=errno.EBADF)
        assert change(0, high | 21, [(2, 0), (3, 0), (5, regular)])[0] == 2
        change(control.fd, 20, [(0, ring.fd)], errno.EBUSY)
        change(control.fd, 21, [(0, 1)], errno.EINVAL)
        change(control.fd, 21, [(16, 0)], errno.EINVAL)
        enter(2, error=errno.EBADF)
        assert enter(5) == 0

        def separate():
            enter(5, error=errno.EINVAL)
            assert change(control.fd, 20, [(5, control.fd)]) == (1, [5])
            control.push(0, 112)
            assert enter(5, 1) == 1 and control.pop() == (112, 0, 0)

        def replace():
            os.execv(sys.executable, [sys.executable, '-c',
                'import ctypes as c, errno; lib=c.CDLL(None,use_errno=True); '
                'assert lib.syscall(426,5,0,0,16,0,8)==-1 and c.get_errno()==errno.EINVAL'])

        def replace_thread():
            separate()
            replace()

        for threaded in (False, True):
            pid = os.fork()
            if pid == 0:
                separate()
                if threaded:
                    thread = threading.Thread(target=replace_thread)
                    thread.start()
                    thread.join(3)
                    os._exit(1)
                replace()
            assert os.waitpid(pid, 0) == (pid, 0)

        result = []

        def worker():
            separate()
            result.append(1)

        thread = threading.Thread(target=worker)
        thread.start()
        thread.join(3)
        assert result == [1]

        # The original ring remains addressable after both its file
        # number and the first registration handle have been replaced.
        os.dup2(regular, ring.fd)
        assert change(1, high | 21, [(1, 0)])[0] == 1
        enter(1, error=errno.EBADF)
        p = c.create_string_buffer(16 + 8)
        assert syscall(427, 5, high | 8, addr(p), 1) == 0
        assert p.raw[1] == 1
        ring.push(0, 901)
        assert enter(5, 1) == 1 and ring.pop() == (901, 0, 0)
        assert change(5, high | 21, [(5, 0), (0, 0)])[0] == 2
        enter(5, error=errno.EBADF)
        assert change(control.fd, 20, [(auto, control.fd)] * 16) == (16, list(range(16)))
        change(control.fd, 20, [(auto, control.fd)], errno.EBUSY)
        assert change(control.fd, 21, [(i, 0) for i in range(16)])[0] == 16
        # A failed copy of the allocated index must roll back the slot.
        with mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE) as page:
            pointer = addr(c.c_char.from_buffer(page))
            struct.pack_into("=QQ", page, 0, auto, control.fd)
            syscall(10, pointer, 4096, 1)
            syscall(427, control.fd, 20, pointer, 1, error=errno.EFAULT)
            enter(0, error=errno.EBADF)
        locked = Ring(4, DISABLED)
        try:
            register_rules(locked.fd, [(1, 0)])
            assert change(control.fd, 20, [(0, locked.fd)])[0] == 1
            enter(0, error=errno.EBADFD)
            syscall(427, 0, high | 12, 0, 0)
            change(0, high | 20, [(4, control.fd)], errno.EACCES)
            change(0, high | 21, [(0, 0)], errno.EACCES)
            assert change(control.fd, 21, [(0, 0)])[0] == 1
        finally:
            locked.close()
        return True
    finally:
        os.close(regular)
        ring.close()
        control.close()


def timed_enter(guest):
    """Match Linux's extended enter ABI, including short completion batches."""
    ring = Ring(8)
    slow = (word * 2)(4, 0)
    short = (word * 2)(0, 20_000_000)
    immediate = (word * 2)()
    args = (word * 3)(0, 8, addr(short))
    read, write = os.pipe()

    def enter(timeout, minimum=1, count=0, usec=0, error=None):
        args[1] = 8 | (usec << 32)
        args[2] = addr(timeout) if timeout is not None else 0
        return syscall(426, ring.fd, count, minimum, 9, addr(args), 24, error=error)

    try:
        assert ring.features & (1 << 8)
        for bad in (0, 8, 23, (1 << 32) + 24):
            syscall(426, ring.fd, 0, 1, 9, addr(args), bad, error=errno.EINVAL)
        syscall(426, ring.fd, 0, 1, 9, 0, 24, error=errno.EFAULT)
        args[2] = 1
        syscall(426, ring.fd, 0, 1, 9, addr(args), 24, error=errno.EFAULT)
        if guest:
            args[0] = 1
            enter(short, error=errno.EOPNOTSUPP)
            args[0] = 0
            enter((word * 2)(0, 1_000_000_000), error=errno.EINVAL)
        enter(immediate, error=errno.ETIME)
        start = time.monotonic()
        enter(short, error=errno.ETIME)
        assert .01 < time.monotonic() - start < 2
        # A timeout of enter never inserts a CQE.
        assert ring.read(ring.cq[0]) == ring.read(ring.cq[1])
        ring.push(0, 0x41)
        assert enter(short, 2, 1) == 1
        assert enter(short, 2) == 0
        assert ring.pop() == (0x41, 0, 0)
        if ring.features & (1 << 15):
            ring.push(0, 0x42)
            start = time.monotonic()
            assert enter(slow, 2, 1, 20_000) == 1
            assert .01 < time.monotonic() - start < 2
            assert ring.pop() == (0x42, 0, 0)
            # No events at the first deadline, keep waiting for the second.
            start = time.monotonic()
            enter(short, usec=1000, error=errno.ETIME)
            assert .01 < time.monotonic() - start < 2
            enter(None, usec=1000, error=errno.ETIME)
        # A submitted poll stays live after the waiting call times out.
        ring.push(6, 0x43, read, op_flags=select.POLLIN)
        assert enter(short, 1, 1) == 1
        trigger = threading.Timer(.04, os.write, args=(write, b'!'))
        trigger.start()
        try:
            assert enter(slow) == 0
            assert ring.pop() == (0x43, select.POLLIN, 0)
        finally:
            trigger.join()
        assert os.read(read, 1) == b'!'
    finally:
        os.close(read)
        os.close(write)
        ring.close()


def ring_clocks():
    ring = Ring(8)

    def stamp(clock_id, delta=35_000_000):
        ns = time.clock_gettime_ns(clock_id) + delta
        return (word * 2)(*divmod(ns, 1_000_000_000))

    def clock(clock_id, reserved=0, error=None):
        value = (c.c_uint32 * 4)(clock_id, 0, 0, reserved)
        return syscall(427, ring.fd, 29, addr(value), 0, error=error)

    try:
        syscall(427, ring.fd, 29, 0, 0, error=errno.EINVAL)
        syscall(427, ring.fd, 29, 1, 1, error=errno.EINVAL)
        syscall(427, ring.fd, 29, 1, 0, error=errno.EFAULT)
        clock(time.CLOCK_REALTIME, error=errno.EINVAL)
        clock(time.CLOCK_BOOTTIME, 1, error=errno.EINVAL)
        for clock_id in (time.CLOCK_BOOTTIME, time.CLOCK_MONOTONIC):
            clock(clock_id)
            before = time.monotonic()
            end = stamp(clock_id)
            args = (word * 3)(0, 8, addr(end))
            syscall(426, ring.fd, 0, 1, 41, addr(args), 24, error=errno.ETIME)
            assert .015 < time.monotonic() - before < 2
            assert ring.read(ring.cq[0]) == ring.read(ring.cq[1])
            syscall(426, ring.fd, 0, 1, 41, addr(args), 24, error=errno.ETIME)

        for clock_id, mask in [(time.CLOCK_MONOTONIC, 0), (time.CLOCK_BOOTTIME, 4),
                               (time.CLOCK_REALTIME, 8)]:
            for flags in (mask, mask | 1):
                before = time.monotonic()
                due = stamp(clock_id) if flags & 1 else (word * 2)(0, 35_000_000)
                ring.push(11, 17, length=1, buf=addr(due), op_flags=flags)
                assert ring.submit(1, 1) == 1
                assert ring.pop() == (17, -errno.ETIME, 0)
                assert .015 < time.monotonic() - before < 2
            slow = (word * 2)(15, 0)
            ring.push(11, 21, length=1, buf=addr(slow), op_flags=mask)
            assert ring.submit(1) == 1
            before = time.monotonic()
            due = stamp(clock_id)
            ring.push(12, 22, buf=21, offset=addr(due), op_flags=3)
            assert ring.submit(1, 2) == 1
            assert [ring.pop(), ring.pop()] == [(22, 0, 0), (21, -errno.ETIME, 0)]
            assert .015 < time.monotonic() - before < 2
        for flags in (12, 13, 65):
            ring.push(11, 23, length=1, buf=addr(slow), op_flags=flags)
            assert ring.submit(1, 1) == 1 and ring.pop() == (23, -errno.EINVAL, 0)
    finally:
        ring.close()


def common():
    params = PARAMS()
    syscall(425, 0, addr(params), error=errno.EINVAL)
    syscall(425, 4, 0, error=errno.EFAULT)
    for i in (2, 7, 8, 9):
        params[i] = 1
        syscall(425, 4, addr(params), error=errno.EINVAL)
        params[i] = 0
    ring = Ring(3)
    fd = os.memfd_create('data')
    try:
        os.write(fd, b'abcdefgh')
        os.lseek(fd, 0, 0)
        dest = c.create_string_buffer(8)
        vec = (word * 4)(addr(dest) + 4, 4, addr(dest), 4)
        for i in range(17):
            ring.push(0, 0x9000000000000000 + i)
            ring.push(1, i, fd, 1, addr(vec), 2)
            assert ring.submit(2, 2) == 2
            assert ring.pop() == (0x9000000000000000 + i, 0, 0)
            assert ring.pop() == (i, 7, 0)
            assert dest.raw == b'fgh\x00bcde'
        assert os.lseek(fd, 0, 1) == 0
        ring.push(1, 40, fd, 2**64 - 1, addr(vec), 2)
        ring.push(1, 41, -1, 0, addr(vec), 2)
        ring.push(255, 42)
        assert ring.submit(3) == 3
        assert ring.pop() == (40, 8, 0)
        assert ring.pop() == (41, -errno.EBADF, 0)
        assert ring.pop() == (42, -errno.EINVAL, 0)
        assert os.lseek(fd, 0, 1) == 8
        syscall(426, ring.fd, 1, 0, 8, 0, 8, error=errno.EINVAL)
        syscall(426, ring.fd, 1, 0, 0, 1, 8, error=errno.EFAULT)
        syscall(426, fd, 1, 0, 0, 0, 8, error=errno.EBADF)
    finally:
        os.close(fd)
        ring.close()


def nop_batches():
    for flags in (0, NO_SQARRAY | SQE128 | CQE32):
        ring = Ring(8, flags)
        try:
            for batch in range(12):
                results = []
                for i in range(7):
                    tag = (1 << 63) + 7 * batch + i
                    skip = batch % 4 == 0 or i == 2
                    ring.push(0, tag, flags=64 if skip else 0)
                    if not skip:
                        results.append((tag, 0, 0))
                assert ring.submit(7, len(results)) == 7
                assert [ring.pop() for _ in results] == results
                assert ring.read(ring.cq[0]) == ring.read(ring.cq[1])
                assert ring.read(ring.sq[0]) == 7 * (batch + 1)
            assert ring.read(ring.cq[4]) == 0
        finally:
            ring.close()


def skip_read_flags(guest, skip, last):
    # bvisor finishes these reads during submission. On Linux, link
    # each suppressed read to the following visible completion before
    # checking or reusing any destination. Always wait for the last read.
    if not skip or last:
        return 0
    return 64 if guest else 64 | 4


def readv_batches(guest):
    for flags in (0, NO_SQARRAY | SQE128 | CQE32 | 128):
        ring = Ring(32, flags)
        fd = os.memfd_create("readv")
        second = os.memfd_create("second")
        try:
            body = bytes(range(256))
            os.write(fd, body)
            os.write(second, body[::-1])
            table = (c.c_int * 1)(second)
            assert syscall(427, ring.fd, 2, addr(table), 1) == 0
            arrays = (word * (32 * 4))()
            dest = c.create_string_buffer(256)
            for index in range(32):
                i = index * 4
                arrays[i:i+4] = addr(dest) + index * 8, 3, addr(dest) + index * 8 + 3, 5
            # Reverse the order on each wrap and mix registered files,
            # ordinary descriptors, skipped successes and completion gaps.
            for iteration in range(5):
                order = list(range(31))
                if iteration % 2:
                    order.reverse()
                results = []
                expected = bytearray(256)
                for index in order:
                    target = index % 3
                    tag = (1 << 63) + index
                    skip = skip_read_flags(guest, index % 4 == 0, index == order[-1])
                    mode = int(target == 1) | skip
                    ring.push(1, tag, [fd, 0, second][target], index * 8, addr(arrays) + index * 32, 2, flags=mode)
                    data = body if target == 0 else body[::-1]
                    expected[index*8:index*8+8] = data[index*8:index*8+8]
                    if not skip:
                        results.append((tag, 8, 0))
                assert ring.submit(31, len(results)) == 31
                assert sorted(ring.pop() for _ in results) == sorted(results)
                assert dest.raw == expected
                c.memset(addr(dest), 0, len(dest))
            # A table fault stops submission unless SUBMIT_ALL is set.
            for tag, p in enumerate((addr(arrays), 1, addr(arrays) + 64)):
                ring.push(1, tag, fd, 0, p, 2)
            assert ring.submit(3) == (3 if flags & 128 else 2)
            if not flags & 128:
                assert ring.submit(1) == 1
            ring.submit(0, 3)
            assert sorted(ring.pop() for _ in range(3)) == [(0, 8, 0), (1, -errno.EFAULT, 0), (2, 8, 0)]
            assert dest.raw[:8] == dest.raw[16:24] == body[:8]
            # A linked table fault must cancel even an earlier hard link.
            for opcode in (1, 2):
                for link in (4, 8):
                    ring.push(23, 810, fd, 400, addr(dest), 4, flags=link)
                    ring.push(opcode, 811, fd, 0, 1, 1)
                    assert ring.submit(2) == 2
                    ring.submit(0, 2)
                    assert sorted(ring.pop() for _ in range(2)) == [
                        (810, -errno.ECANCELED, 0), (811, -errno.EFAULT, 0)]
                    assert os.fstat(fd).st_size == len(body)
            # A chain imports all vector tables before executing any member.
            ring.push(2, 812, fd, 0, addr(arrays), 2, flags=4)
            ring.push(1, 813, fd, 0, addr(arrays) + 32, 2)
            assert ring.submit(2) == 2
            ring.submit(0, 2)
            assert sorted(ring.pop() for _ in range(2)) == [(812, 8, 0), (813, 8, 0)]
            assert dest.raw[8:16] == body[:8]
            if not guest:
                continue
            # An earlier READV changes the second vector's destination.
            # Blood retains submission order for these inline operations.
            later = (word * 2)(addr(dest), 8)
            first = (word * 2)(addr(later), 16)
            os.pwrite(fd, struct.pack('<QQ', addr(dest) + 32, 8), 0)
            ring.push(1, 900, fd, 0, addr(first), 1)
            ring.push(1, 901, second, 0, addr(later), 1)
            assert ring.submit(2, 2) == 2
            assert [ring.pop() for _ in range(2)] == [(900, 16, 0), (901, 8, 0)]
            assert dest.raw[32:40] == body[::-1][:8] and dest.raw[:8] == body[:8]
            # Reuse the iovec across 32 entries and submit a bad FD
            # half way through. Its replacement is read on the next call.
            for i in range(32):
                ring.push(1, i, second if i != 16 else -1, i, addr(later), 1)
            assert ring.submit(32, 32) == 32
            assert [ring.pop() for i in range(32)] == [(i, 8 if i != 16 else -errno.EBADF, 0) for i in range(32)]
            assert dest.raw[32:40] == body[::-1][31:39]
            os.dup2(fd, second)
            for i in range(4):
                ring.push(1, i, second, 32, addr(later), 1)
            assert ring.submit(4, 4) == 4
            assert [ring.pop() for i in range(4)] == [(i, 8, 0) for i in range(4)]
            assert dest.raw[32:40] == body[32:40]
        finally:
            ring.close()
            os.close(fd)
            os.close(second)


def readv_destinations(guest):
    # Keep all destinations in a single private VMA for the common case.
    # Both the registered and ordinary paths must preserve iovec order.
    fd = os.memfd_create('batch-output')
    ring = Ring(32, CQE32 | SQE128 | NO_SQARRAY)
    data = bytes(range(256)) * 256
    os.write(fd, data)
    page = mmap.mmap(-1, 65536, flags=mmap.MAP_PRIVATE)
    base = addr(c.c_char.from_buffer(page))
    table = (word * 128)()
    try:
        pin = c.c_int(fd)
        assert syscall(427, ring.fd, 2, addr(pin), 1) == 0
        for size in (8, 2048):
            half = size // 2
            for i in range(32):
                dest = base + i * size
                table[4*i:4*i+4] = dest + half, half, dest, half
            for fixed in (False, True):
                for n in range(1, 4):
                    count = 32 - n % 2
                    page[:] = bytes(len(page))
                    expected = bytearray(len(page))
                    results = []
                    for i in range(count):
                        skip = skip_read_flags(guest, i % 7 == 2, i + 1 == count)
                        off = (count - i - 1) * size
                        ring.push(1, i, 0 if fixed else fd, off, addr(table) + 32*i, 2,
                                  flags=int(fixed) | skip)
                        expected[i*size:(i+1)*size] = data[off+half:off+size] + data[off:off+half]
                        if not skip:
                            results.append((i, size, 0))
                    assert ring.submit(count, len(results)) == count
                    assert sorted(ring.pop() for _ in results) == results
                    assert page[:] == expected
                    assert ring.read(ring.cq[0]) == ring.read(ring.cq[1])
        # Join adjacent offsets but retain gaps, repeats, reverse seeks and
        # every completion tag. NO_SQARRAY wraps inside each iteration.
        for opcode in ((1, 22) if guest else (1,)):
            for fixed in (False, True):
                offsets = [500, 508, 516, 524, 61, 69, 69, 70, 240, 248, 256, 264, 0]
                for i, off in enumerate(offsets):
                    start = base + i*8
                    table[2*i:2*i+2] = start, 8
                    args = (addr(table) + i*16, 1) if opcode == 1 else (start, 8)
                    ring.push(opcode, 420 + i, 0 if fixed else fd, off, *args, flags=int(fixed))
                count = len(offsets)
                assert ring.submit(count, count) == count
                assert sorted(ring.pop() for _ in offsets) == [(420+i, 8, 0) for i in range(count)]
                assert page[:count*8] == b''.join(data[off:off+8] for off in offsets)
        # Touching ranges, reverse reads of different lengths, duplicate
        # offsets and a dense suffix must all scatter in the original order.
        ranges = [(100, 3), (103, 19), (701, 24), (709, 19), (690, 15), (690, 14),
                  (714, 14), (70, 9), (79, 11)] + [(91, 17)] * 23
        for fixed in (False, True):
            for i, (off, length) in enumerate(ranges):
                dest = base + 32*i
                table[4*i:4*i+4] = dest + 1, length-1, dest, 1
                ring.push(1, i, 0 if fixed else fd, off, addr(table) + i*32, 2, flags=int(fixed))
            assert ring.submit(32, 32) == 32
            assert sorted(ring.pop() for _ in ranges) == [(i, n, 0) for i, (_, n) in enumerate(ranges)]
            for i, (off, length) in enumerate(ranges):
                expected = data[off:off+length]
                assert page[32*i:32*i+length] == expected[-1:] + expected[:-1]
        # EOF in the middle of the batch must neither zero-fill the suffix
        # nor stop later requests from completing.
        page[:24] = b'X' * 24
        for i, off in enumerate((3, 65533, 81)):
            table[2*i:2*i+2] = base + i*8, 8
            ring.push(1, i, fd, off, addr(table) + i*16, 1)
        assert ring.submit(3, 3) == 3
        assert sorted(ring.pop() for _ in range(3)) == [(0,8,0), (1,3,0), (2,8,0)]
        assert page[:24] == data[3:11] + data[-3:] + b'X'*5 + data[81:89]
        page[:32] = b'Q'*32
        for i, off in enumerate((65528, 65530, 65530, 65536)):
            table[2*i:2*i+2] = base + i*8, 8
            ring.push(1, i, fd, off, addr(table) + 16*i, 1)
        assert ring.submit(4, 4) == 4
        assert sorted(ring.pop() for _ in range(4)) == [(0,8,0), (1,6,0), (2,6,0), (3,0,0)]
        assert page[:32] == data[-8:] + (data[-6:] + b'QQ')*2 + b'Q'*8
        # A single READV can scatter a short final vector, including
        # when positions overlap or point back to the start of the page.
        for fixed in (False, True):
            page[:12] = b'X' * 12
            table[:8] = base+6, 4, base, 4, base+2, 4, base+10, 2
            ring.push(1, 37, 0 if fixed else fd, len(data)-11, addr(table), 4, flags=int(fixed))
            assert ring.submit(1, 1) == 1 and ring.pop() == (37, 11, 0)
            assert page[:12] == data[-7:-5] + data[-3:] + b'X' + data[-11:-7] + b'XX'
        if guest:
            # Results written to a shared mapping of the source must
            # become visible before the next positional read.
            with mmap.mmap(fd, 4096, flags=mmap.MAP_SHARED, trackfd=False) as source:
                ptr = addr(c.c_char.from_buffer(source))
                table[:4] = ptr + 100, 8, ptr + 108, 8
                ring.push(1, 101, fd, 200, addr(table), 1)
                ring.push(1, 102, fd, 100, addr(table) + 16, 1)
                assert ring.submit(2, 2) == 2
                assert [ring.pop(), ring.pop()] == [(101,8,0), (102,8,0)]
                assert source[100:116] == data[200:208] * 2
            # A read-only page, including one that splits an iovec,
            # must not receive any forced or partial writes.
            page[4088:8200] = b'Q' * 4112
            syscall(10, base + 4096, 4096, 1)
            try:
                for i, rel in enumerate((4088, 4092, 4100, 8192)):
                    table[2*i:2*i+2] = base + rel, 8
                    ring.push(1, i, fd, 8*i, addr(table) + 16*i, 1)
                assert ring.submit(4, 4) == 4
                assert [ring.pop() for _ in range(4)] == [
                    (0,8,0), (1,-errno.EFAULT,0), (2,-errno.EFAULT,0), (3,8,0)]
                assert page[4088:8200] == data[:8] + b'Q'*4096 + data[24:32]
                for fixed in (False, True):
                    # Stop at the first bad iovec without touching the
                    # next writable one. A first-element fault is EFAULT.
                    for pos in (0, 1, 2):
                        parts = [base, base + 8, base + 16]
                        parts[pos] = base + 4096
                        page[:24] = b'Z'*24
                        for i, ptr in enumerate(parts):
                            table[i*2:i*2+2] = ptr, 8
                        ring.push(1, 41, 0 if fixed else fd, 0, addr(table), 3, flags=int(fixed))
                        assert ring.submit(1, 1) == 1
                        assert ring.pop() == (41, pos*8 if pos else -errno.EFAULT, 0)
                        assert page[:24] == data[:pos*8] + b'Z'*(24-pos*8)
                        assert page[4096:4104] == b'Q'*8
            finally:
                syscall(10, base + 4096, 4096, 3)
        assert os.lseek(fd, 0, 1) == len(data)
    finally:
        page.close()
        ring.close()
        os.close(fd)


def readv_callers():
    ring = Ring(4)
    first, other = os.memfd_create('leader'), os.memfd_create('worker')
    dest = c.create_string_buffer(8)
    table = (word * 2)(addr(dest), 8)

    def check(expected):
        for i in range(4):
            ring.push(1, i, first, 0, addr(table), 1)
        assert ring.submit(4, 4) == 4
        assert [ring.pop() for _ in range(4)] == [(i, 8, 0) for i in range(4)]
        assert dest.raw == expected, dest.raw

    def replace():
        os.dup2(other, first)
        check(b'worker!!')

    try:
        os.write(first, b'leader!!')
        os.write(other, b'worker!!')
        check(b'leader!!')
        pid = os.fork()
        if not pid:
            try:
                replace()
            except BaseException:
                os._exit(2)
            os._exit(0)
        assert os.waitpid(pid, 0) == (pid, 0)
        assert dest.raw == b'leader!!'
        check(b'leader!!')
        ok = []

        def thread():
            # CLONE_FILES gives this thread a private descriptor table.
            # Its ring has the same identity and source FD number.
            syscall(272, 0x400)
            replace()
            ok.append(True)

        worker = threading.Thread(target=thread)
        worker.start()
        worker.join()
        assert ok == [True]
        check(b'leader!!')
    finally:
        ring.close()
        os.close(first)
        os.close(other)


def skipped():
    ring = Ring(16)
    event = os.eventfd(0, os.EFD_NONBLOCK)
    slow = (word * 2)(30, 0)
    fast = (word * 2)(0, 2_000_000)
    try:
        assert ring.features & (1 << 11)
        ring.push(6, 100, event, flags=64, op_flags=select.POLLOUT)
        ring.push(6, 101, event, flags=64, op_flags=select.POLLIN)
        ring.push(11, 102, buf=addr(slow), length=1, flags=64, offset=1)
        ring.push(0, 103)
        assert ring.submit(4, 1) == 4
        assert ring.pop() == (103, 0, 0)
        os.eventfd_write(event, 1)
        ring.push(11, 104, buf=addr(fast), length=1, flags=64, op_flags=32)
        ring.push(11, 105, buf=addr(fast), length=1, flags=64)
        assert ring.submit(2, 1) == 2
        assert ring.pop() == (105, -errno.ETIME, 0)
        ring.push(11, 106, buf=addr(slow), length=1, flags=64, op_flags=32)
        assert ring.submit(1) == 1
        ring.push(12, 107, buf=106, flags=64)
        assert ring.submit(1, 1) == 1
        assert ring.pop() == (106, -errno.ECANCELED, 0)
        ring.push(0, 108)
        assert ring.submit(1, 1) == 1 and ring.pop() == (108, 0, 0)
        assert ring.read(ring.cq[0]) == ring.read(ring.cq[1])
    finally:
        os.close(event)
        ring.close()


def linked(guest):
    link, hard, skip, submit_all = 4, 8, 64, 128
    canceled = -errno.ECANCELED
    fd = os.memfd_create('linked')
    data = c.create_string_buffer(b'abcdef')
    dst = c.create_string_buffer(8)
    vec = (word * 4)(addr(dst), 2, addr(dst) + 2, 5)

    def results(entries):
        # Independent chains may complete in either order on Linux.
        ring.submit(0, len(entries))
        actual = sorted(ring.pop() for _ in entries)
        assert actual == [(tag, rc, 0) for tag, rc in entries], (actual, entries)
        assert ring.read(ring.cq[0]) == ring.read(ring.cq[1])

    try:
        for layout in (0, SQE128 | CQE32 | NO_SQARRAY):
            ring = Ring(8, layout)
            try:
                os.ftruncate(fd, 0)
                slot = c.c_int(fd)
                syscall(427, ring.fd, 2, addr(slot), 1)
                ring.push(23, 1, fd, 0, addr(data), 6, flags=link)
                ring.push(3, 2, fd, flags=link | skip)
                ring.push(22, 3, 0, 0, addr(dst), 6, flags=1)
                assert ring.submit(3) == 3
                results([(1, 6), (3, 6)])
                assert dst.value == b'abcdef'
                # No canceled write can grow or change the file, including
                # after an SQ wrap and a skipped successful submission.
                for op, target, length in [(22, dst, 7), (1, vec, 2)]:
                    for flags in (link, link | skip, hard, hard | skip):
                        os.ftruncate(fd, 6)
                        ring.push(op, 4, fd, 0, addr(target), length, flags=flags)
                        ring.push(23, 5, fd, 6, addr(data), 1, flags=link)
                        ring.push(0, 6)
                        ring.push(0, 7)
                        assert ring.submit(4) == 4
                        if flags & hard:
                            results([(4, 6), (5, 1), (6, 0), (7, 0)])
                            assert os.pread(fd, 8, 0) == b'abcdefa'
                        else:
                            rest = [] if flags & skip else [(5, canceled), (6, canceled)]
                            results([(4, 6), *rest, (7, 0)])
                            assert os.pread(fd, 8, 0) == b'abcdef'
                for flags, expected in [(link, canceled), (hard, 0)]:
                    ring.push(22, 8, -1, 0, addr(dst), 6, flags=flags)
                    ring.push(0, 9)
                    assert ring.submit(2) == 2
                    results([(8, -errno.EBADF), (9, expected)])
                # A final LINK in one enter call cannot cancel the next batch.
                ring.push(22, 10, -1, 0, addr(dst), 6, flags=link)
                ring.push(0, 11)
                assert ring.submit(1) == 1 and ring.submit(1) == 1
                results([(10, -errno.EBADF), (11, 0)])
                # Submission failures cancel even prior hard links.
                ring.push(23, 12, fd, 12, addr(data), 6, flags=hard)
                ring.push(255, 13, flags=link)
                ring.push(0, 14)
                assert ring.submit(3) == 3
                results([(12, canceled), (13, -errno.EINVAL), (14, canceled)])
                assert os.fstat(fd).st_size == 7
                if guest:
                    t = (word * 2)(1, 0)
                    ring.push(11, 15, buf=addr(t), length=1, flags=link)
                    ring.push(23, 16, fd, 12, addr(data), 6)
                    assert ring.submit(2) == 2
                    results([(15, -errno.EOPNOTSUPP), (16, canceled)])
                    assert os.fstat(fd).st_size == 7
            finally:
                ring.close()
        for setup in (0, submit_all):
            ring = Ring(4, setup)
            try:
                ring.push(255, 20)
                ring.push(0, 21)
                n = ring.submit(2)
                assert n == (2 if setup else 1)
                if n == 1:
                    assert ring.submit(1) == 1
                results([(20, -errno.EINVAL), (21, 0)])
            finally:
                ring.close()
        ring = Ring(4, DISABLED)
        try:
            register_rules(ring.fd, [(1, 23), (2, link)])
            syscall(427, ring.fd, 12, 0, 0)
            ring.push(23, 22, fd, 12, addr(data), 6, flags=link)
            ring.push(0, 23)
            assert ring.submit(2) == 2
            results([(22, canceled), (23, -errno.EACCES)])
            assert os.fstat(fd).st_size == 7
        finally:
            ring.close()
    finally:
        os.close(fd)


def guest():
    ring = Ring(2)
    fd = os.memfd_create('writes')
    try:
        data = c.create_string_buffer(b'words')
        arr = (word * 4)(addr(data) + 1, 2, addr(data) + 3, 2)
        # Deliberately submit in a different order than the backing array.
        ring.push(23, 11, fd, 0, addr(data), 5, index=1)
        ring.push(2, 12, fd, 5, addr(arr), 2, index=0)
        assert ring.submit(2, 2) == 2
        assert ring.pop() == (11, 5, 0)
        assert ring.pop() == (12, 4, 0)
        assert os.pread(fd, 9, 0) == b'wordsords'
        ring.push(22, 13, fd, 3, addr(data), 5)
        ring.push(3, 14, fd)
        assert ring.submit(2, 2) == 2
        assert ring.pop() == (13, 5, 0) and ring.pop() == (14, 0, 0)
        assert data.value == b'dsord'
        ring.push(22, 15, fd, 0, addr(data), 65537)
        ring.push(23, 16, fd, 0, addr(data), 5, flags=2)
        assert ring.submit(2) == 2
        assert ring.pop() == (15, -errno.EINVAL, 0) and ring.pop() == (16, -errno.EINVAL, 0)
        with open('/dev/null', 'rb') as f:
            ring.push(22, 17, f.fileno(), 0, addr(data), 5)
            assert ring.submit(1) == 1
            assert ring.pop() == (17, -errno.EOPNOTSUPP, 0)
        ring.push(0, 18, index=0xffffffff)
        assert ring.submit(1) == 1 and ring.read(ring.sq[5]) == 1
        # Never trust writable copies of the queue geometry or kernel counters.
        for offset in (ring.sq[0], ring.sq[2], ring.sq[3], ring.cq[1], ring.cq[2], ring.cq[3]):
            ring.put(offset, 0xffffffff)
        ring.push(0, 19)
        assert ring.submit(1) == 1 and ring.pop() == (19, 0, 0)
        tail = ring.read(ring.sq[1])
        ring.put(ring.sq[1], tail + ring.size + 1)
        ring.submit(1, error=errno.EINVAL)
        ring.put(ring.sq[1], tail)
        for i in range(5):
            ring.push(0, i)
            assert ring.submit(1) == 1
        assert ring.read(ring.cq[4]) == 1
        assert [ring.pop() for _ in range(4)] == [(i, 0, 0) for i in range(4)]
        current = ring.fd
        ring.fd = os.dup(current)
        os.close(current)
        assert fcntl.fcntl(ring.fd, fcntl.F_GET_SEALS) & 7 == 7
        received = []
        thread = threading.Thread(target=lambda: received.append(ring.submit(0, 1)))
        thread.start()
        time.sleep(.02)
        ring.push(0, 42)
        assert ring.submit(1) == 1
        thread.join(3)
        assert received == [0] and ring.pop() == (42, 0, 0)
        syscall(427, ring.fd, 0, 0, 0, error=errno.EFAULT)
    finally:
        os.close(fd)
        ring.close()
    for i in range(80):
        other = Ring(1)
        other.push(0, i)
        assert other.submit(1) == 1 and other.pop() == (i, 0, 0)
        other.close()


def buffer_ring(guest):
    ring = Ring(8, CQE32 | NO_SQARRAY)
    fd = os.memfd_create("pbuf")
    os.write(fd, b"abcdefgh01234567")
    mem = mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE)
    base = addr(c.c_char.from_buffer(mem))
    dest = c.create_string_buffer(64)
    target = addr(dest)
    gid = 0xfffd

    def reg(op, group=gid, start=base, count=4, flags=0, minimum=0, reserved=0, error=None):
        data = c.create_string_buffer(struct.pack("=QIHHII16x",start,count,group,flags,minimum,reserved))
        return syscall(427, ring.fd, op, addr(data), 1, error=error)

    def status(which=gid, error=None):
        args = (c.c_uint32 * 10)(which, 999)
        syscall(427, ring.fd, 26, addr(args), 1, error=error)
        assert args[0] == which
        return args[1]

    def read(offset, length, result, bid=None, more=False, vector=False):
        iov = (word*2)(1, length)
        ring.push(1 if vector else 22, 8, fd, offset, addr(iov) if vector else 0,
                  1 if vector else length, flags=32, buf_index=gid)
        assert ring.submit(1,1) == 1
        actual = ring.pop()
        assert actual == (8,result,0 if bid is None else (bid << 16) | (17 if more else 1)), actual

    def add(i, bid):
        struct.pack_into('=QIH', mem, (i % 4)*16, target+(i%4)*8, 8, bid)

    def publish(n):
        struct.pack_into('=H',mem,14,n)

    try:
        status(error=errno.ENOENT)
        reg(23, error=errno.ENOENT)
        reg(22, start=0, error=errno.EFAULT)
        reg(22, start=base+16, error=errno.EINVAL)
        reg(22, count=3, error=errno.EINVAL)
        reg(22, count=65536, error=errno.EINVAL)
        reg(22, reserved=1, error=errno.EINVAL)
        reg(22, flags=8, error=errno.EINVAL)
        reg(22)
        reg(22, error=errno.EEXIST)
        reg(23, flags=2, error=errno.EINVAL)
        status(gid+65536,error=errno.ENOENT)
        assert status() == 0
        ring.push(31, 3, 1, 12, target, 4, buf_index=gid)
        ring.push(32, 4, 1, buf_index=gid)
        assert ring.submit(2,2) == 2
        assert [ring.pop(),ring.pop()] == [(3,-errno.EINVAL,0),(4,-errno.EINVAL,0)]
        read(0, 8, -errno.ENOBUFS)
        if guest:
            publish(5)
            read(0, 1, -errno.EINVAL)
            publish(0)
        for n in range(0, 32, 4):
            for i in range(n,n+4):
                add(i, 1000+i)
            publish(n+4)
            for i in range(n,n+4):
                read(i%4, 9, 8, 1000+i, vector=bool(i%2))
                assert status() == i+1
                assert dest.raw[(i%4)*8:(i%4+1)*8] == b"abcdefgh01234567"[i%4:i%4+8]
            read(0, 8, -errno.ENOBUFS)
        reg(23)
        status(error=errno.ENOENT)

        add(0, 0xffff)
        add(1, 0)
        publish(2)
        reg(22, flags=2)
        read(1, 2, 2, 65535, True)
        assert status() == 0 and dest.raw[:2] == b'bc'
        assert struct.unpack_from('=QIHH',mem) == (target+2,6,65535,2)
        read(32, 1, 0, 65535, True)
        read(15, 3, 1, 65535, True, True)
        assert struct.unpack_from('=QIHH',mem) == (target+6,2,65535,2)
        read(4, 3, 2, 65535)
        assert status() == 1 and dest.raw[6:8] == b'ef'
        read(0, 0, 8, 0)
        assert status() == 2 and dest.raw[8:16] == b'abcdefgh'
        reg(23)

        if guest:
            add(0,77)
            publish(1)
            reg(22, flags=2, minimum=4)
            child = os.fork()
            if not child:
                try:
                    read(0,5,-errno.EFAULT)
                    os._exit(0)
                except BaseException:
                    os._exit(1)
            assert os.waitpid(child,0)[1]==0
            assert status()==0
            read(3,5,5,77)
            assert status()==1 and dest.raw[:5] == b'defgh'
            reg(23)
            reg(22, flags=1, start=0, error=errno.EOPNOTSUPP)

        ring.push(31, 3, 1, 12, target, 4, buf_index=gid)
        assert ring.submit(1,1) == 1 and ring.pop()==(3,0,0)
        reg(22, error=errno.EEXIST)
        status(error=errno.EINVAL)
        reg(23, error=errno.EINVAL)
        read(0, 0, 4, 12)
        publish(0)
        reg(22)
        reg(23)
    finally:
        mem.close()
        ring.close()
        os.close(fd)


def provided_buffers(guest):
    select_buffer = 32
    fd = os.memfd_create("provided")
    source = b'abcdefgh01234567'
    os.write(fd, source)
    region = c.create_string_buffer(96)
    base = addr(region)
    vector = (word * 2)(1, 5)
    ring = Ring(16, CQE32 | SQE128)
    group = 65535

    def one(op, n, result, offset=0, buf=0, length=0, flags=0, bid=None, pool=group, extra=0):
        ring.push(op, 99, n, offset, buf, length, flags=flags, buf_index=pool, op_flags=extra)
        assert ring.submit(1, 1) == 1
        actual = ring.pop()
        assert actual == (99, result, 0 if bid is None else 1 | (bid << 16)), (op, result, bid, actual)

    try:
        one(32, 1, -errno.ENOENT)
        one(31, 4, 0, 10, base, 8)
        one(31, 1, 0, 65535, base+32, 5)
        one(31, 2, 0, 0, base+64, 4, pool=0)
        # Neither an invalid file nor malformed READV consumes a buffer.
        one(22, -1, -errno.EBADF, flags=select_buffer)
        one(1, fd, -errno.EINVAL, 0, addr(vector), 2, select_buffer)
        one(1, fd, -errno.EFAULT, 0, 0, 1, select_buffer)
        one(22, fd, 8, 0, 1, 0, select_buffer, 10)
        assert region.raw[:8] == source[:8]
        one(1, fd, 5, 3, addr(vector), 1, select_buffer, 11)
        assert region.raw[8:16] == source[3:8] + bytes(3)
        one(22, fd, 0, 16, 0, 8, select_buffer, 12)
        one(32, 1, 1)
        one(22, fd, 5, 6, 1, 6, select_buffer, 65535)
        assert region.raw[32:37] == source[6:11]
        one(22, fd, -errno.ENOBUFS, flags=select_buffer)
        one(32, 4, 0)
        one(22, fd, 4, 4, 0, 5, select_buffer, 0, pool=0)
        assert region.raw[64:72] == source[4:8] + bytes(4)
        one(32, 5, 1, pool=0)
        one(31, 1, 0, 2, 0, 8)
        one(22, fd, -errno.ENOBUFS, 0, 0, 1, select_buffer, 2)
        one(31, 1, 0, 3, 1, 8)
        one(22, fd, -errno.EFAULT, 0, 0, 1, select_buffer, 3)
        for n, start, error in [(0, 0, errno.E2BIG), (-1, 0, errno.E2BIG), (1, 65536, errno.E2BIG),
                                (4, 65534, errno.EINVAL)]:
            one(31, n, -error, start, base, 1)
        one(31, 2, -errno.EOVERFLOW, 0, (1 << 64)-2, 4)
        one(31, 1, -errno.EINVAL, 0, base, 1, extra=1)
        one(32, 0, -errno.EINVAL)
        one(32, 1, -errno.EINVAL, length=1)
        one(23, fd, -errno.EOPNOTSUPP, buf=base, length=1, flags=select_buffer)
        one(32, 2, 0)
        # A failed linked read must leave a cancelled request's group untouched.
        one(31, 1, 0, 21, base+40, 4)
        ring.push(22, 1, fd, 0, 0, 1, flags=select_buffer | 4, buf_index=15)
        ring.push(22, 2, fd, 0, 0, 1, flags=select_buffer, buf_index=group)
        assert ring.submit(2, 2) == 2
        assert [ring.pop(), ring.pop()] == [(1,-errno.ENOBUFS,0), (2,-errno.ECANCELED,0)]
        one(22, fd, 2, 1, 0, 2, select_buffer, 21)
        assert region.raw[40:42] == source[1:3]
        # Both the buffer and its identifier advance in FIFO order.
        number = c.c_int(fd)
        syscall(427, ring.fd, 2, addr(number), 1)
        one(31, 8, 0, 42, base+48, 2)
        for i in range(8):
            ring.push(22, i, 0, 2*i, 1, 2, flags=select_buffer | 1, buf_index=group)
        assert ring.submit(8, 8) == 8
        for i in range(8):
            assert ring.pop() == (i, 2, 1 | ((42+i) << 16))
        assert region.raw[48:64] == source
        if guest:
            one(31, 1, -errno.EINVAL, 0, base, 0)
            one(31, 65536, 0, 0, base, 1)
            one(31, 1, -errno.ENOMEM, 0, base, 1)
            one(32, 65535, 65535)
            one(32, 65536, 1)
            one(32, 1, 0)
    finally:
        ring.close()
        os.close(fd)


def registered_buffers(guest):
    ring = Ring(4)
    fd = os.memfd_create("registered")
    first = c.create_string_buffer(b"_abcdefgh_")
    second = c.create_string_buffer(b"ABCDEFGHIJ")
    a, b = addr(first) + 1, addr(second) + 1
    vectors = (word * 6)(a, 8, 0, 0, b, 8)
    tags = (word * 3)(0x123456789ABCDEF0, 0, 321)

    def resource(op, *values, error=None):
        arg = (word * 4)(*values)
        return syscall(427, ring.fd, op, addr(arg), 32, error=error)

    def read(slot, location, size, result):
        ring.push(4, 12, fd, 0, location, size, buf_index=slot)
        assert ring.submit(1, 1) == 1
        got = ring.pop()
        assert got == (12, result, 0), (slot, size, got)

    try:
        syscall(427, ring.fd, 1, 0, 0, error=errno.ENXIO)
        syscall(427, ring.fd, 0, 0, 3, error=errno.EFAULT)
        syscall(427, ring.fd, 0, addr(vectors), 0, error=errno.EINVAL)
        for base, size in [(0, 1), (a, 0), (1, 8), (b, 1 << 31)]:
            invalid = (word * 4)(a, 8, base, size)
            syscall(427, ring.fd, 0, addr(invalid), 2, error=errno.EFAULT)
        read(0, a, 1, -errno.EFAULT)
        assert syscall(427, ring.fd, 0, addr(vectors), 3) == 0
        syscall(427, ring.fd, 0, addr(vectors), 3, error=errno.EBUSY)
        # Registration takes a snapshot of the iovecs, not their current contents.
        vectors[0] = b
        first[2] = b'!'
        fixed = c.c_int(fd)
        assert syscall(427, ring.fd, 2, addr(fixed), 1) == 0
        ring.push(5, 10, 0, 0, a + 1, 5, flags=1 | 4)
        ring.push(4, 11, 0, 0, b + 2, 5, flags=1, buf_index=2)
        assert ring.submit(2, 2) == 2
        assert [ring.pop(), ring.pop()] == [(10, 5, 0), (11, 5, 0)]
        assert os.pread(fd, 8, 0) == b"!cdef" and second.value == b"ABC!cdefIJ"
        for slot, address, size in [(0, a - 1, 1), (0, a + 7, 2), (0, b, 1), (1, b, 1),
                                    (3, b, 1), (65535, a, 8), (2, (1 << 64) - 2, 4)]:
            read(slot, address, size, -errno.EFAULT)
        read(2, b + 7, 1, 1)
        read(2, b + 8, 0, 0)
        vectors[0] = a
        syscall(427, ring.fd, 1, 0, 1, error=errno.EINVAL)
        assert syscall(427, ring.fd, 1, 0, 0) == 0
        read(2, b, 1, -errno.EFAULT)

        sparse = (1 << 32) | 3
        resource(15, sparse, 0, addr(vectors), error=errno.EINVAL)
        resource(15, sparse, 0, 0, addr(tags), error=errno.EINVAL)
        assert resource(15, sparse) == 0
        read(2, b, 3, -errno.EFAULT)
        resource(16, 1, addr(vectors), addr(tags), 3, error=errno.EINVAL)
        resource(16, 0xffffffff, addr(vectors), 0, 3, error=errno.EOVERFLOW)
        assert resource(16, 0, addr(vectors), addr(tags), 3) == 3
        read(2, b, 3, 3)
        # Retiring one tagged entry completes even if a later iovec is bad.
        replacements = (word * 4)(0, 0, 0, 12)
        assert resource(16, 0, addr(replacements), 0, 2) == 1
        assert ring.submit(0, 1) == 0 and ring.pop() == (tags[0], 0, 0)
        read(0, a, 1, -errno.EFAULT)
        assert resource(16, 2, addr(vectors), 0, 1) == 1
        assert ring.submit(0, 1) == 0 and ring.pop() == (tags[2], 0, 0)
        read(2, a, 5, 5)
        syscall(427, ring.fd, 1, 0, 0)
        assert resource(15, 3, 0, addr(vectors), addr(tags)) == 0
        read(0, a, 2, 2)
        if guest:
            checked = []

            def other_thread():
                read(2, b, 2, 2)
                checked.append(True)

            worker = threading.Thread(target=other_thread)
            worker.start()
            worker.join()
            assert checked == [True]
            child = os.fork()
            if not child:
                read(0, a, 3, -errno.EFAULT)
                os._exit(0)
            assert os.waitpid(child, 0)[1] == 0
            read(0, a, 3, 3)
            syscall(427, ring.fd, 1, 0, 0)
            # A registered address grants no access after a permission change.
            with mmap.mmap(-1, 4096) as page:
                base = addr(c.c_char.from_buffer(page))
                span = (word * 2)(base, 128)
                syscall(427, ring.fd, 0, addr(span), 1)
                assert lib.mprotect(word(base), 4096, 1) == 0
                read(0, base, 5, -errno.EFAULT)
                assert page[:5] == bytes(5)
                syscall(427, ring.fd, 1, 0, 0)
                syscall(427, ring.fd, 0, addr(span), 1, error=errno.EFAULT)
                assert lib.mprotect(word(base), 4096, 3) == 0
                syscall(427, ring.fd, 0, addr(span), 1)
            read(0, base, 5, -errno.EFAULT)
            syscall(427, ring.fd, 1, 0, 0)
            resource(15, (1 << 32) | 257, error=errno.EINVAL)
    finally:
        ring.close()
        os.close(fd)


def file_attributes(guest):
    """Use syscall and ring attributes interchangeably on a private file."""
    import tempfile
    ring = Ring(8)
    key = c.create_string_buffer(b'user.binary-\xff')
    value = c.create_string_buffer(b'one\x00two\xff')
    size = len(value.raw)
    out = c.create_string_buffer(size + 1)

    def one(op, target, expected, *, name=addr(key), dest=addr(out), length=size, **kwargs):
        ring.push(op, 1, target, dest, name, length, **kwargs)
        assert ring.submit(1, 1) == 1
        result = ring.pop()
        assert result == (1, expected, 0), (op, expected, result, kwargs)

    try:
        with tempfile.NamedTemporaryFile(dir='/tmp') as file:
            fd = file.fileno()
            one(43, fd, -errno.ENODATA)
            one(41, fd, -errno.ENODATA, op_flags=2)
            one(41, fd, -errno.ENODATA, op_flags=3)
            one(41, fd, 0, dest=addr(value), op_flags=1)
            assert os.getxattr(fd, key.value) == value.raw
            one(41, fd, -errno.EEXIST, op_flags=1)
            one(41, fd, -errno.EEXIST, op_flags=3)
            one(43, fd, size, length=0, dest=0)
            one(43, fd, -errno.ERANGE, length=size-1)
            one(43, fd, -errno.EFAULT, dest=1)
            one(43, fd, size)
            assert out.raw == value.raw + b'\0'
            os.setxattr(fd, key.value, b'abc')
            one(43, fd, 3)
            assert out.raw[:3] == b'abc'
            one(41, fd, 0, dest=0, length=0, op_flags=2)
            assert os.getxattr(fd, key.value) == b''
            one(43, fd, 0, dest=0)
            for op in (41, 43):
                one(op, fd, -errno.EFAULT, name=0)
                one(op, fd, -errno.EBADF, flags=1)
                one(op, -1, -errno.EBADF)
                for bad in (b'', b'user.'+b'z'*251):
                    name = c.create_string_buffer(bad)
                    one(op, fd, -errno.ERANGE, name=addr(name))
            one(43, fd, -errno.EINVAL, op_flags=1)
            one(41, fd, -errno.EINVAL, op_flags=4)
            one(41, fd, -errno.E2BIG, length=65537)
            one(41, fd, -errno.EFAULT, dest=0)
            if guest:
                protected = c.create_string_buffer(b'security.capability')
                one(41, fd, -errno.EPERM, name=addr(protected))
                one(43, fd, -errno.ENODATA, name=addr(protected))
                with open('/bin/sh', 'rb') as outside:
                    one(41, outside.fileno(), -errno.EOPNOTSUPP)
                    one(43, outside.fileno(), -errno.EOPNOTSUPP)
            # Both name and value import before the first READ executes.
            os.write(fd, b'X')
            ring.push(22, 10, fd, 0, addr(value), 1, flags=4)
            ring.push(22, 11, fd, 0, addr(key), 1, flags=4)
            ring.push(41, 12, fd, addr(value), addr(key), size, flags=4, op_flags=2)
            ring.push(43, 13, fd, addr(out), addr(key), size)
            assert ring.submit(4, 4) == 4
            assert [ring.pop() for _ in range(4)] == [(10, 1, 0), (11, 1, 0), (12, 0, 0), (13, size, 0)]
            assert key[0] == value[0] == b'X' and out.raw[:size] == b'one\x00two\xff\x00'
            key[0] = b'u'
            assert os.getxattr(fd, key.value) == out.raw[:size]
            for op, target, dest, length, error, canceled in (
                    (43, fd, addr(out), 1, errno.ERANGE, 0),
                    (41, fd, 1, 1, errno.EFAULT, -errno.ECANCELED),
                    (43, -1, addr(out), size, errno.EBADF, -errno.ECANCELED)):
                ring.push(op, 2, target, dest, addr(key), length, flags=4)
                ring.push(0, 3)
                assert ring.submit(2, 2) == 2
                assert ring.pop() == (2, -error, 0) and ring.pop() == (3, canceled, 0)
            os.removexattr(fd, key.value)
            one(43, fd, -errno.ENODATA)
    finally:
        ring.close()


def file_metadata(guest):
    """STATX through an existing open description, including prep vs issue errors."""
    import tempfile
    ring = Ring(8)
    fd = os.memfd_create("metadata", os.MFD_ALLOW_SEALING)
    empty = c.create_string_buffer(b'')
    output = c.create_string_buffer(258)

    def one(target, error=0, *, path=addr(empty), result=addr(output)+1,
            how=0x1000, mask=0x7ff, **kwargs):
        c.memset(addr(output), 0xa7, 258)
        ring.push(21, 500, target, result, path, mask, op_flags=how, **kwargs)
        assert ring.submit(1, 1) == 1
        event = ring.pop()
        assert event == (500, -error, 0), (event, error, how, mask, kwargs)
        if error:
            assert output.raw == b'\xa7' * 258
        else:
            native = c.create_string_buffer(256)
            assert syscall(332, target, path, how, mask, addr(native)) == 0
            assert output.raw == b'\xa7' + native.raw + b'\xa7'

    try:
        os.write(fd, b'record')
        with tempfile.NamedTemporaryFile(dir='/tmp') as file:
            os.write(file.fileno(), b'info')
            for target in (fd, file.fileno()):
                for how in (0x1000, 0x1100, 0x1800, 0x3000, 0x5000):
                    for mask in (0, 0x7ff, 0x1fff):
                        one(target, how=how, mask=mask)
        assert os.lseek(fd, 0, 1) == 6
        one(fd, errno.EFAULT, path=0)
        one(fd, errno.ENOENT, how=0)
        one(fd, errno.EINVAL, how=0x7000)
        one(fd, errno.EINVAL, how=0x1001)
        one(fd, errno.EINVAL, mask=0x80000000)
        one(fd, errno.EFAULT, result=1)
        one(-1, errno.EBADF)
        one(0, errno.EBADF, flags=1)
        one(fd, errno.EINVAL, buf_index=1)
        one(fd, errno.EINVAL, file_index=1)
        if guest:
            name = c.create_string_buffer(b'/proc/version')
            one(fd, errno.EOPNOTSUPP, path=addr(name))
            one(-100, errno.EOPNOTSUPP)
            with open('/bin/sh', 'rb') as outside:
                one(outside.fileno(), errno.EOPNOTSUPP)
        # Prep imports the empty pathname before the linked READ changes it.
        ring.push(22, 40, fd, 0, addr(empty), 1, flags=4)
        ring.push(21, 41, fd, addr(output), addr(empty), 0x7ff, op_flags=0x1000)
        assert ring.submit(2, 2) == 2
        assert ring.pop() == (40, 1, 0) and ring.pop() == (41, 0, 0)
        assert empty.raw == b'r' and struct.unpack_from("<Q", output, 40)[0] == 6
        empty[0] = 0
        # The bad pathname fails prep. Output faults and bad file numbers
        # reach issue and leave the linked NOP intact.
        for target, name, result, error, second in (
                (fd, 0, addr(output), errno.EFAULT, -errno.ECANCELED),
                (fd, addr(empty), 1, errno.EFAULT, 0),
                (-1, addr(empty), addr(output), errno.EBADF, 0)):
            ring.push(21, 42, target, result, name, 0x7ff, op_flags=0x1000, flags=4)
            ring.push(0, 43)
            assert ring.submit(2, 2) == 2
            assert ring.pop() == (42, -error, 0) and ring.pop() == (43, second, 0)
    finally:
        ring.close()
        os.close(fd)


def file_ranges(guest):
    """Compare shmem allocation, punching, range sync and soft links."""
    import resource
    import tempfile
    ring = Ring(8)
    fd = os.memfd_create("ranges", os.MFD_ALLOW_SEALING)
    limit = resource.getrlimit(resource.RLIMIT_FSIZE)

    def one(op, target, error=0, **kwargs):
        ring.push(op, 100, target, **kwargs)
        assert ring.submit(1, 1) == 1
        event = ring.pop()
        assert event == (100, -error, 0), (op, target, error, kwargs, event)

    try:
        os.write(fd, b'a' * 8192)
        table = (c.c_int * 2)(fd, -1)
        syscall(427, ring.fd, 2, addr(table), 2)
        one(17, fd, offset=8192, buf=4096, length=1)
        assert os.fstat(fd).st_size == 8192
        one(17, 0, offset=8192, buf=4096, flags=1)
        assert os.fstat(fd).st_size == 12288 and os.pread(fd, 4096, 8192) == bytes(4096)
        one(17, fd, offset=100, buf=4010, length=3)
        assert os.pread(fd, 8192, 0) == b'a' * 100 + bytes(4010) + b'a' * 4082
        assert os.lseek(fd, 0, os.SEEK_CUR) == 8192
        for flags in range(8):
            one(8, fd, offset=1, length=4097, op_flags=flags)
        one(8, 0, flags=1, length=0, op_flags=7)
        one(8, fd, errno.EINVAL, offset=2**63-1, length=1)
        one(8, fd, errno.EINVAL, offset=2**64-1)
        one(8, fd, errno.EINVAL, op_flags=8)
        one(8, fd, errno.EINVAL, buf=1)
        one(3, fd, errno.EINVAL, buf=1)
        one(17, fd, errno.EINVAL, offset=2**63, buf=1)
        one(17, fd, errno.EINVAL, buf=0)
        one(17, fd, errno.EINVAL, buf=2**63)
        one(17, fd, errno.EFBIG, offset=2**63-1, buf=1)
        one(17, fd, errno.EOPNOTSUPP, length=2, buf=8192)
        one(17, fd, errno.EINVAL, op_flags=1, buf=8192)
        ro = os.open(f'/proc/self/fd/{fd}', os.O_RDONLY)
        try:
            one(17, ro, errno.EBADF, buf=1)
            one(8, ro, length=8192, op_flags=7)
        finally:
            os.close(ro)
        for hint in range(6):
            one(24, fd, offset=2**64-1, length=32, op_flags=hint)
            one(24, 0, flags=1, offset=33, buf=2**32+2, op_flags=hint)
        one(24, fd, errno.EINVAL, buf=2**63, length=1)
        one(24, fd, errno.EINVAL, op_flags=6)
        ring.push(24, 110, fd, op_flags=6, flags=4)
        ring.push(0, 111)
        assert ring.submit(2, 2) == 2
        assert sorted((ring.pop(), ring.pop())) == [(110, -errno.EINVAL, 0), (111, -errno.ECANCELED, 0)]
        for op in (8, 17, 24):
            one(op, 1, errno.EBADF, flags=1)
            one(op, -1, errno.EBADF)
            for field in ('buf_index', 'file_index'):
                one(op, fd, errno.EINVAL, **{field: 1})
        if guest:
            one(17, fd, errno.EOPNOTSUPP, buf=65537)
            with open('/dev/null', 'rb') as other:
                one(8, other.fileno(), errno.EOPNOTSUPP)
                one(17, other.fileno(), errno.EOPNOTSUPP, buf=1)
            resource.setrlimit(resource.RLIMIT_FSIZE, (13000, limit[1]))
            try:
                one(17, fd, errno.EFBIG, offset=12288, buf=4096, length=1)
                one(17, 0, errno.EFBIG, flags=1, offset=12288, buf=4096)
                assert os.fstat(fd).st_size == 12288
            finally:
                resource.setrlimit(resource.RLIMIT_FSIZE, limit)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE)
        one(17, fd, errno.EPERM, offset=12288, buf=4096)
        one(17, 0, errno.EPERM, offset=4096, buf=4096, length=3, flags=1)
        for op, failure, args in [(8, errno.EINVAL, dict(op_flags=8)),
                                  (17, errno.EPERM, dict(offset=12288, buf=1))]:
            ring.push(op, 120, fd, flags=4, **args)
            ring.push(0, 121)
            assert ring.submit(2, 2) == 2
            assert [ring.pop(), ring.pop()] == [(120, -failure, 0), (121, 0, 0)]
            ring.push(op, 122, fd, flags=4 | 64, **args)
            ring.push(0, 123)
            assert ring.submit(2, 1) == 2 and ring.pop() == (123, 0, 0)
        with tempfile.NamedTemporaryFile(dir="/tmp") as file:
            ring.push(17, 130, file.fileno(), 8192, 16384, flags=4)
            ring.push(8, 131, file.fileno(), length=24576, op_flags=7)
            assert ring.submit(2, 2) == 2
            assert [ring.pop(), ring.pop()] == [(130, 0, 0), (131, 0, 0)]
            assert os.fstat(file.fileno()).st_size == 24576
    finally:
        ring.close()
        os.close(fd)


def truncate(guest):
    """Check both descriptor forms, offset preservation and failure handling."""
    import resource
    import tempfile
    ring = Ring(8)
    fd = os.memfd_create("truncate", os.MFD_ALLOW_SEALING)
    limit = resource.getrlimit(resource.RLIMIT_FSIZE)

    def resize(target, size, error=0, **kwargs):
        ring.push(55, 91, target, size, **kwargs)
        assert ring.submit(1, 1) == 1
        event = ring.pop()
        assert event == (91, -error, 0), (event, size, error, kwargs)

    try:
        os.write(fd, b"contents")
        table = (c.c_int * 2)(fd, -1)
        syscall(427, ring.fd, 2, addr(table), 2)
        for field in ["buf", "length", "op_flags", "buf_index", "file_index"]:
            resize(fd, 1, errno.EINVAL, **{field: 1})
        resize(1, 1, errno.EBADF, flags=1)
        resize(-1, 0, errno.EBADF)
        assert os.fstat(fd).st_size == 8
        ro = os.open(f"/proc/self/fd/{fd}", os.O_RDONLY)
        try:
            resize(ro, 4, errno.EINVAL)
        finally:
            os.close(ro)
        resize(fd, 3)
        assert os.lseek(fd, 0, os.SEEK_CUR) == 8
        resize(0, 8, flags=1)
        assert os.pread(fd, 12, 0) == b"con" + bytes(5)
        resize(0, 2**32 + 7, flags=1)
        assert os.fstat(fd).st_size == 2**32 + 7
        resize(fd, 9)
        assert os.lseek(fd, 0, os.SEEK_CUR) == 8
        if guest:
            resize(fd, 2**64 - 1, errno.EINVAL)
            resource.setrlimit(resource.RLIMIT_FSIZE, (10, limit[1]))
            try:
                resize(fd, 10)
                resize(0, 11, errno.EFBIG, flags=1)
                assert os.fstat(fd).st_size == 10
            finally:
                resource.setrlimit(resource.RLIMIT_FSIZE, limit)
            with open("/dev/null", "rb") as null:
                resize(null.fileno(), 0, errno.EOPNOTSUPP)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW)
        resize(fd, 42, errno.EPERM)
        ring.push(55, 92, 0, 0, flags=5)
        ring.push(0, 93)
        assert ring.submit(2, 2) == 2
        # io_ftruncate reports the seal error without marking the link
        # failed. Lookup errors still cancel subsequent operations.
        assert [ring.pop(), ring.pop()] == [(92, -errno.EPERM, 0), (93, 0, 0)]
        ring.push(55, 96, 0, 0, flags=5 | 64)
        ring.push(0, 97)
        assert ring.submit(2, 1) == 2
        assert ring.pop() == (97, 0, 0)
        ring.push(55, 98, 1, 0, flags=5)
        ring.push(0, 99)
        assert ring.submit(2, 2) == 2
        assert sorted((ring.pop(), ring.pop())) == [(98, -errno.EBADF, 0), (99, -errno.ECANCELED, 0)]
        with tempfile.NamedTemporaryFile(dir="/tmp") as file:
            ring.push(55, 94, file.fileno(), 64, flags=4)
            ring.push(55, 95, file.fileno(), 21)
            assert ring.submit(2, 2) == 2
            assert [ring.pop(), ring.pop()] == [(94, 0, 0), (95, 0, 0)]
            assert os.fstat(file.fileno()).st_size == 21
    finally:
        ring.close()
        os.close(fd)


def file_slots(guest):
    """Compare direct CLOSE and FIXED_FD_INSTALL with the native ring."""
    ring = Ring(8)
    source = os.memfd_create("slots")
    installed = []

    def submit(op, fd, code=None, **kwargs):
        ring.push(op, 71, fd, **kwargs)
        assert ring.submit(1, 1) == 1
        tag, result, flags = ring.pop()
        assert (tag, flags) == (71, 0)
        if code is None:
            assert result >= 0, result
            installed.append(result)
        else:
            assert result == -code, (op, fd, kwargs, result, -code)
        return result

    try:
        os.write(source, b"two handles")
        os.lseek(source, 0, os.SEEK_SET)
        submit(19, 0, errno.ENXIO, file_index=1)
        fds = (c.c_int * 3)(source, -1, source)
        tags = (word * 3)(0x777777, 0, 0)
        reg = (word * 4)(3, 0, addr(fds), addr(tags))
        assert syscall(427, ring.fd, 13, addr(reg), 32) == 0
        submit(19, 0, errno.EINVAL, file_index=4)
        submit(19, 0, errno.EBADF, file_index=2)
        submit(19, 1, errno.EINVAL, file_index=1)
        submit(19, 0, errno.EBADF, flags=1, file_index=1)
        submit(54, 1, errno.EBADF, flags=1)
        submit(54, 0, errno.EBADF)
        submit(54, 0, errno.EINVAL, flags=1, file_index=1)
        submit(54, 0, errno.EINVAL, flags=1, op_flags=2)
        if guest:
            submit(19, source, errno.EOPNOTSUPP)
            assert os.fstat(source).st_size == 11
        first = submit(54, 0, flags=1)
        assert first != source and not os.get_inheritable(first)
        assert os.read(first, 3) == b"two" and os.read(source, 1) == b" "
        ring.push(19, 72, 0, file_index=1)
        assert ring.submit(1, 2) == 1
        assert sorted((ring.pop(), ring.pop())) == [(72, 0, 0), (tags[0], 0, 0)]
        submit(54, 0, errno.EBADF, flags=1)
        submit(19, 0, errno.EBADF, file_index=1)
        # A failed close cancels its successor. A successful install can
        # be followed immediately by removal of the same slot.
        ring.push(19, 73, 0, file_index=1, flags=4)
        ring.push(19, 74, 0, file_index=3)
        assert ring.submit(2, 2) == 2
        assert sorted((ring.pop(), ring.pop())) == [(73, -errno.EBADF, 0), (74, -errno.ECANCELED, 0)]
        ring.push(54, 75, 2, flags=5, op_flags=1)
        ring.push(19, 76, 0, file_index=3)
        assert ring.submit(2, 2) == 2
        (tag, second, flags), closed = sorted((ring.pop(), ring.pop()))
        assert (tag, flags) == (75, 0) and second >= 0 and closed == (76, 0, 0)
        installed.append(second)
        submit(54, 2, errno.EBADF, flags=1)
        assert os.get_inheritable(second)
        assert os.read(second, 4) == b"hand" and os.read(first, 3) == b"les"
    finally:
        for fd in installed:
            os.close(fd)
        os.close(source)
        ring.close()


def resources(guest):
    """Compare sparse tables, tag retirement, and FILES_UPDATE SQEs with Linux."""
    ring = Ring(8)
    other = Ring(1)
    alias = os.dup(other.fd)
    first = os.memfd_create("first")
    second = os.memfd_create("second")
    data = c.create_string_buffer(8)
    tag = 0xFEDCBA9987654321

    def register(op, *words, size=32, error=None):
        arg = (word * 4)(*words)
        return syscall(427, ring.fd, op, addr(arg), size, error=error)

    def read(slot, content):
        ring.push(22, 11, slot, 0, addr(data), 8, flags=1)
        assert ring.submit(1, 1) == 1
        expected = -errno.EBADF if content is None else len(content)
        assert ring.pop() == (11, expected, 0)
        if content is not None:
            assert data.raw[:len(content)] == content

    try:
        os.write(first, b"first")
        os.write(second, b"second")
        assert ring.features & (1 << 10)
        sparse = (1 << 32) | 3
        fds = (c.c_int * 3)(first, -1, second)
        tags = (word * 3)(tag, 0, 81)
        for op in (13, 14):
            register(op, 0, error=errno.EINVAL, size=31)
            register(op, 0, error=errno.EINVAL)
            syscall(427, ring.fd, op, 1, 32, error=errno.EFAULT)
        register(13, sparse, 0, addr(fds), 0, error=errno.EINVAL)
        register(13, 3, 1, addr(fds), 0, error=errno.EINVAL)
        register(13, 3 | (2 << 32), error=errno.EINVAL)
        register(13, sparse, 0, 0, addr(tags), error=errno.EINVAL)
        assert register(13, sparse) == 0
        read(2, None)
        register(14, 0, addr(fds), 0, (1 << 32) | 3, error=errno.EINVAL)
        register(14, 1 << 32, addr(fds), 0, 3, error=errno.EINVAL)
        register(14, 0xFFFFFFFF, addr(fds), 0, 3, error=errno.EOVERFLOW)
        assert register(14, 0, addr(fds), addr(tags), 3) == 3
        read(0, b"first")
        read(1, None)
        read(2, b"second")
        fds[:] = [-2, first, -1]
        assert register(14, 0, addr(fds), 0, 3) == 3
        assert ring.submit(0, 1) == 0 and ring.pop() == (81, 0, 0)
        read(0, b"first")
        read(1, b"first")
        read(2, None)
        fds[:] = [second, -2, -1]
        ring.push(20, 14, offset=0, buf=addr(fds), length=3)
        assert ring.submit(1, 2) == 1
        assert sorted([ring.pop(), ring.pop()]) == [(14, 3, 0), (tag, 0, 0)]
        read(0, b"second")
        read(1, b"first")
        fds[:] = [first, second, -1]
        ring.push(20, 15, offset=0xFFFFFFFF, buf=addr(fds), length=2)
        assert ring.submit(1, 1) == 1
        assert ring.pop() == (15, 1, 0) and fds[0] == 2 and fds[1] == second
        read(2, b"first")
        ring.push(20, 16, offset=0xFFFFFFFF, buf=addr(fds)+4, length=1)
        assert ring.submit(1, 1) == 1 and ring.pop() == (16, -errno.ENFILE, 0)
        syscall(427, ring.fd, 3, 0, 0)
        fds[:] = [first, -1, second]
        assert register(13, 3, 0, addr(fds), addr(tags)) == 0
        read(0, b"first")
        read(1, None)
        if guest:
            # Every route into the table enforces the same pin policy.
            for candidate in (ring.fd, other.fd, alias):
                fds[0] = candidate
                register(14, 1, addr(fds), 0, 1, error=errno.EBADF)
                for offset in (1, 0xFFFFFFFF):
                    ring.push(20, 19, offset=offset, buf=addr(fds), length=1)
                    assert ring.submit(1, 1) == 1 and ring.pop() == (19, -errno.EBADF, 0)
            read(1, None)
            fds[0] = -2
            register(14, 0, addr(fds), addr(tags), 1, error=errno.EINVAL)
            read(0, b"first")
    finally:
        os.close(first)
        os.close(second)
        os.close(alias)
        other.close()
        ring.close()


def multishot_polls():
    ring = Ring(16)
    trigger = os.eventfd(0, os.EFD_NONBLOCK)
    read, write = os.pipe()
    kept = os.dup(read)
    timeout = (word * 2)(2, 0)
    args = (word * 3)(0, 8, addr(timeout))

    def ready(*expected):
        assert syscall(426, ring.fd, 0, len(expected), 9, addr(args), 24) == 0
        actual = sorted(ring.pop() for _ in expected)
        assert actual == sorted(expected), (actual, expected)

    def quiet():
        time.sleep(.01)
        syscall(426, ring.fd, 0, 0, 1, 0, 8)
        assert ring.read(ring.cq[0]) == ring.read(ring.cq[1])

    try:
        # The same target can carry more than one independent registration.
        for tag in (40, 41):
            ring.push(6, tag, trigger, length=1, op_flags=select.POLLIN)
        assert ring.submit(2) == 2
        for value in (2, 3):
            os.eventfd_write(trigger, value)
            ready((40, select.POLLIN, 2), (41, select.POLLIN, 2))
            quiet()
            assert os.eventfd_read(trigger) == value
        ring.push(7, 42, buf=40, offset=43, length=4)
        assert ring.submit(1) == 1
        ready((42, 0, 0))
        ring.push(7, 44, buf=41)
        assert ring.submit(1) == 1
        ready((41, -errno.ECANCELED, 0), (44, 0, 0))
        os.eventfd_write(trigger, 1)
        ready((43, select.POLLIN, 2))
        assert os.eventfd_read(trigger) == 1
        ring.push(14, 45, fd=trigger, op_flags=2 | 1)
        assert ring.submit(1) == 1
        ready((43, -errno.ECANCELED, 0), (45, 1, 0))

        # Register a ready pipe and reuse the original descriptor number.
        os.write(write, b'a')
        ring.push(6, 50, read, length=1, op_flags=select.POLLIN)
        assert ring.submit(1) == 1
        ready((50, select.POLLIN, 2))
        os.dup2(trigger, read)
        quiet()
        assert os.read(kept, 1) == b'a'
        for data in (b'b', b'c'):
            os.write(write, data)
            ready((50, select.POLLIN, 2))
            assert os.read(kept, 1) == data
        ring.push(7, 51, buf=50)
        assert ring.submit(1) == 1
        ready((50, -errno.ECANCELED, 0), (51, 0, 0))
        ring.push(6, 52, kept, length=1, flags=64, op_flags=select.POLLIN)
        assert ring.submit(1) == 1
        ready((52, -errno.EINVAL, 0))
        quiet()
    finally:
        for fd in (read, kept, write, trigger):
            os.close(fd)
        ring.close()


def linked_timers():
    ring = Ring(16, SQE128 | CQE32)
    trigger = os.eventfd(0, os.EFD_NONBLOCK)
    slow = (word * 2)(20, 0)
    short = (word * 2)(0, 40_000_000)
    cancelled, expired = -errno.ECANCELED, -errno.ETIME

    def pair(main=1, watch=2, *, source=trigger, timeout=slow, flags=4, skip=False, clock=0):
        ring.push(6, main, source, flags=flags, op_flags=select.POLLIN)
        ring.push(15, watch, buf=addr(timeout), length=1, flags=64 if skip else 0, op_flags=clock)
        assert ring.submit(2) == 2

    def results(*pairs):
        # Linux can post a successful remove before completing its
        # targets. Independent target records are compared by tag.
        max_wait = (word * 2)(2, 0)
        args = (word * 3)(0, 8, addr(max_wait))
        assert syscall(426, ring.fd, 0, len(pairs), 9, addr(args), 24) == 0
        actual = [ring.pop() for _ in pairs]
        assert sorted(actual) == sorted((tag, rc, 0) for tag, rc in pairs), actual
        assert ring.read(ring.cq[0]) == ring.read(ring.cq[1])

    try:
        ring.push(15, 2, buf=addr(short), length=1)
        assert ring.submit(1) == 1
        results((2, -errno.EINVAL))
        ring.push(0, 1, flags=4)
        ring.push(15, 2, buf=addr(slow), length=1)
        assert ring.submit(2) == 2
        results((1, 0), (2, cancelled))
        pair(source=-1)
        results((1, -errno.EBADF), (2, cancelled))
        pair(timeout=short, flags=8)
        results((1, cancelled), (2, expired))
        pair(timeout=short, skip=True)
        results((1, cancelled))
        pair(flags=4 | 64)
        os.eventfd_write(trigger, 1)
        results((2, cancelled))
        assert os.eventfd_read(trigger) == 1
        pair()
        os.eventfd_write(trigger, 1)
        results((1, select.POLLIN), (2, cancelled))
        assert os.eventfd_read(trigger) == 1

        # Two polls may legitimately use the same user_data. Only the
        # second deadline expires. Its sibling remains ready to signal.
        pair(90, 91)
        pair(90, 92, timeout=short)
        results((90, cancelled), (92, expired))
        os.eventfd_write(trigger, 1)
        results((90, select.POLLIN), (91, cancelled))
        assert os.eventfd_read(trigger) == 1

        for op in (7, 14):
            pair()
            ring.push(op, 3, buf=1)
            assert ring.submit(1) == 1
            results((1, cancelled), (2, cancelled), (3, 0))
        for mask in (18, 19):
            pair()
            ring.push(12, 3, buf=2, offset=addr(short), op_flags=16)
            assert ring.submit(1) == 1
            results((3, -errno.ENOENT))
            when = (word * 2)(*divmod(time.monotonic_ns() + 40_000_000, 10**9)) if mask & 1 else short
            ring.push(12, 4, buf=2, offset=addr(when), op_flags=mask)
            assert ring.submit(1) == 1
            results((4, 0), (1, cancelled), (2, expired))

        for first, second, expected in [(short, slow, (expired, cancelled)),
                                        (slow, short, (cancelled, expired))]:
            ring.push(11, 5, buf=addr(first), length=1, flags=4)
            ring.push(15, 6, buf=addr(second), length=1)
            assert ring.submit(2) == 2
            results((5, expected[0]), (6, expected[1]))
        ring.push(6, 8, trigger, flags=4, op_flags=select.POLLIN)
        ring.push(15, 9, buf=addr(slow), length=0)
        assert ring.submit(2) == 2
        results((8, cancelled), (9, -errno.EINVAL))
    finally:
        ring.close()
        os.close(trigger)


def allocation_ranges():
    ring = Ring(8)
    source = os.memfd_create('slots')
    files = (c.c_int * 7)(*([-1] * 7))

    def assign(start, count, reserved=0, error=None):
        interval = (word * 2)(start | count << 32, reserved)
        return syscall(427, ring.fd, 25, addr(interval), 0, error=error)

    def allocate(count, expected):
        fds = (c.c_int * count)(*([source] * count))
        ring.push(20, 56, offset=0xFFFFFFFF, buf=addr(fds), length=count)
        assert ring.submit(1, 1) == 1
        rc = len(expected) if expected else -errno.ENFILE
        got = ring.pop()
        assert got == (56, rc, 0), got
        assert list(fds) == expected + [source] * (count - len(expected)), list(fds)

    try:
        assign(0, 1, error=errno.EINVAL)
        syscall(427, ring.fd, 2, addr(files), len(files))
        assign(2, 3)
        syscall(427, ring.fd, 25, 0, 0, error=errno.EINVAL)
        syscall(427, ring.fd, 25, 1, 0, error=errno.EFAULT)
        syscall(427, ring.fd, 25, 1, 1, error=errno.EINVAL)
        assign(2, 6, error=errno.EINVAL)
        assign(0xFFFFFFFF, 1, error=errno.EOVERFLOW)
        assign(0, 1, reserved=1, error=errno.EINVAL)
        allocate(4, [2, 3, 4])
        allocate(1, [])
        assign(1, 5)
        allocate(2, [1, 5])
        assign(0, 0)
        allocate(1, [])
        assign(0, 7)
        allocate(3, [0, 6])
        assign(4, 0)
        syscall(427, ring.fd, 3, 0, 0)
        syscall(427, ring.fd, 2, addr(files), len(files))
        allocate(1, [0])
    finally:
        os.close(source)
        ring.close()


def synchronous_cancel():
    ring = Ring(16)
    trigger = os.eventfd(0, os.EFD_NONBLOCK)
    keep = os.dup(trigger)
    other = os.eventfd(0, os.EFD_NONBLOCK)
    tag = 0xDB00000012345678
    delay = (word * 2)(60, 0)
    all_matches, by_fd, any_match, by_tag, by_op = 1, 2, 4, 16, 32

    def cancel(key=tag, flags=0, fd=-1, op=0, pad=0, tail=0, timeout=(-1, -1), error=None):
        raw = struct.pack("<QiIqqBB22xQ", key, fd, flags, *timeout, op, pad, tail)
        assert len(raw) == 64
        arg = c.create_string_buffer(raw)
        return syscall(427, ring.fd, 24, addr(arg), 1, error=error)

    def arm(key, fd=trigger):
        ring.push(6, key, fd, op_flags=select.POLLIN)
        assert ring.submit(1) == 1

    def timer(key):
        ring.push(11, key, buf=addr(delay), length=1)
        assert ring.submit(1) == 1

    def results(*keys):
        # A sync cancel produces only the targets' completion entries.
        assert ring.submit(0, len(keys)) == 0
        actual = [ring.pop() for _ in keys]
        assert sorted(actual) == sorted((key, -errno.ECANCELED, 0) for key in keys), actual
        assert ring.read(ring.cq[0]) == ring.read(ring.cq[1])

    try:
        arm(tag)
        syscall(427, ring.fd, 24, 0, 1, error=errno.EINVAL)
        syscall(427, ring.fd, 24, 1, 0, error=errno.EINVAL)
        syscall(427, ring.fd, 24, 1, 1, error=errno.EFAULT)
        for invalid in [dict(pad=1), dict(tail=1), dict(flags=64)]:
            cancel(**invalid, error=errno.EINVAL)
        cancel(tag + 1, error=errno.ENOENT)
        cancel(flags=by_fd, error=errno.EBADF)
        assert cancel(timeout=(0, 1)) == 0
        results(tag)
        cancel(error=errno.ENOENT)

        arm(tag)
        arm(tag + 1, keep)
        arm(tag + 2, other)
        os.dup2(other, trigger)
        assert cancel(tag + 1, by_fd | by_tag, keep) == 0
        results(tag + 1)
        assert cancel(flags=by_fd | all_matches, fd=keep) == 1
        results(tag)
        assert cancel(flags=by_fd, fd=trigger) == 0
        results(tag + 2)

        timer(tag)
        timer(tag + 1)
        arm(tag + 2)
        assert cancel(flags=by_op | all_matches, op=6) == 1
        results(tag + 2)
        assert cancel(flags=any_match) == 2
        results(tag, tag + 1)
        assert cancel(flags=all_matches) == 0

        arm(tag)
        arm(tag)
        assert cancel(flags=all_matches) == 2
        results(tag, tag)

        # Completion notifications and a blocked enter must observe
        # cancellation even though no submission accompanies it.
        wake = os.eventfd(0, os.EFD_NONBLOCK)
        try:
            cell = c.c_int(wake)
            syscall(427, ring.fd, 4, addr(cell), 1)
            timer(tag)
            seen = []
            waiter = threading.Thread(target=lambda: seen.append(ring.submit(0, 1)), daemon=True)
            waiter.start()
            time.sleep(0.02)
            assert not seen and cancel() == 0
            waiter.join(2)
            assert seen == [0] and select.select([wake], [], [], 1)[0]
            assert os.eventfd_read(wake) > 0
            results(tag)
            syscall(427, ring.fd, 5, 0, 0)
        finally:
            os.close(wake)
    finally:
        ring.close()
        for fd in (trigger, keep, other):
            os.close(fd)


def registered():
    ring = Ring(4)
    second = Ring(2)
    data = c.create_string_buffer(8)

    def register(*numbers, error=None):
        fds = (c.c_int * len(numbers))(*numbers)
        return syscall(427, ring.fd, 2, addr(fds), len(numbers), error=error)

    def update(offset, *numbers, reserved=0, error=None):
        fds = (c.c_int * len(numbers))(*numbers)
        info = (word * 2)(offset | reserved << 32, addr(fds))
        return syscall(427, ring.fd, 6, addr(info), len(numbers), error=error)

    def read(index, expected):
        ring.push(22, 42, index, 0, addr(data), 8, flags=1)
        assert ring.submit(1) == 1
        size = -errno.EBADF if expected is None else len(expected)
        assert ring.pop() == (42, size, 0)
        if expected is not None:
            assert data.raw[:size] == expected

    for n in (0, 1, 8, 23, 24, 31, 32, 33, 54, 55, 56, 256):
        probe = c.create_string_buffer(16 + n * 8 + 2)
        probe[-1] = b'x'
        assert syscall(427, ring.fd, 8, addr(probe), n) == 0
        assert probe[-1] == b'x' and probe.raw[:2] == bytes((55, min(n, 56)))
        for index in range(min(n, 56)):
            op, flag = struct.unpack_from("<BxH4x", probe, 16 + index * 8)
            assert op == index and flag == int(op in [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14, 15, 17, 19, 20, 21, 22, 23, 24, 26, 27, 31, 32, 34, 40, 41, 43, 47, 48, 49, 54, 55])
        syscall(427, ring.fd, 8, addr(probe), n, error=errno.EINVAL)
    syscall(427, ring.fd, 8, 0, 24, error=errno.EFAULT)
    syscall(427, ring.fd, 8, addr(probe), 257, error=errno.EINVAL)
    syscall(427, ring.fd, 3, 0, 0, error=errno.ENXIO)
    syscall(427, ring.fd, 2, 0, 4, error=errno.EFAULT)
    register(error=errno.EINVAL)
    register(*([-1] * 65), error=errno.EMFILE)
    register(ring.fd, error=errno.EBADF)
    register(second.fd, error=errno.EBADF)
    fd = os.memfd_create('first')
    replacement = os.memfd_create('second')
    try:
        os.write(fd, b'alpha')
        os.write(replacement, b'beta')
        with open('/dev/null', 'rb') as null:
            register(fd, null.fileno(), error=errno.EOPNOTSUPP)
        register(fd, 0x7fffffff, error=errno.EBADF)
        assert register(fd, -1, replacement) == 0
        register(fd, error=errno.EBUSY)
        os.dup2(replacement, fd)
        read(0, b'alpha')
        read(1, None)
        read(2, b'beta')
        read(3, None)
        read(-1, None)
        update(2, fd, fd, error=errno.EINVAL)
        update(1, fd, reserved=1, error=errno.EINVAL)
        assert update(0, -2, fd, -1) == 3
        read(0, b'alpha')
        read(1, b'beta')
        read(2, None)
        assert update(0, fd, 0x7fffffff) == 1
        read(0, b'beta')
        ring.push(23, 61, 1, 1, addr(data), 2, flags=1)
        assert ring.submit(1) == 1 and ring.pop() == (61, 2, 0)
        assert os.pread(fd, 4, 0) == b'bbea'
        syscall(427, ring.fd, 3, 1, 0, error=errno.EINVAL)
        assert syscall(427, ring.fd, 3, 0, 0) == 0
        read(0, None)
        assert register(fd) == 0
    finally:
        os.close(fd)
        os.close(replacement)
        ring.close()
        second.close()


def counters():
    ring = Ring(2)
    event = os.eventfd(0, os.EFD_NONBLOCK)
    alias = os.dup(event)
    item = c.c_int(-1)
    try:
        syscall(427, ring.fd, 5, 0, 0, error=errno.ENXIO)
        syscall(427, ring.fd, 4, 0, 1, error=errno.EFAULT)
        syscall(427, ring.fd, 4, addr(item), 2, error=errno.EINVAL)
        syscall(427, ring.fd, 4, addr(item), 1, error=errno.EBADF)
        item.value = ring.fd
        syscall(427, ring.fd, 4, addr(item), 1, error=errno.EINVAL)
        item.value = alias
        syscall(427, ring.fd, 4, addr(item), 1)
        syscall(427, ring.fd, 7, addr(item), 1, error=errno.EBUSY)
        os.close(alias)
        alias = -1
        ring.push(0, 1)
        ring.push(0, 2)
        assert ring.submit(2) == 2
        assert os.eventfd_read(event) == 1
        assert ring.pop() == (1, 0, 0) and ring.pop() == (2, 0, 0)
        ring.put(ring.cq[6], 1)
        ring.push(0, 3)
        assert ring.submit(1) == 1 and ring.pop() == (3, 0, 0)
        assert not select.select([event], [], [], 0)[0]
        ring.put(ring.cq[6], 0)
        ring.push(22, 4)
        assert ring.submit(1) == 1 and ring.pop() == (4, -errno.EBADF, 0)
        assert os.eventfd_read(event) == 1
        syscall(427, ring.fd, 5, 0, 0)
        item.value = event
        syscall(427, ring.fd, 7, addr(item), 1)
        ring.push(0, 5)
        assert ring.submit(1) == 1 and ring.pop() == (5, 0, 0)
        assert not select.select([event], [], [], 0)[0]
        syscall(427, ring.fd, 5, 0, 0)
    finally:
        if alias >= 0:
            os.close(alias)
        os.close(event)
        ring.close()


def busy_peer():
    """A submission on a second ring can leave a new poll and timer to service."""
    active, quiet = Ring(4), Ring(4)
    event = os.eventfd(0, os.EFD_NONBLOCK)
    delay = (word * 2)(0, 15_000_000)
    try:
        for pass_id in range(3):
            for ring in (active, quiet):
                ring.push(0, pass_id)
                assert ring.submit(1, 1) == 1 and ring.pop() == (pass_id, 0, 0)
            quiet.push(6, 101, event, op_flags=select.POLLIN)
            quiet.push(11, 102, buf=addr(delay), length=1)
            assert quiet.submit(2) == 2
            os.eventfd_write(event, 1)
            end = time.monotonic() + 2
            while quiet.read(quiet.cq[1]) - quiet.read(quiet.cq[0]) < 2:
                active.push(0, 103)
                assert active.submit(1, 1) == 1 and active.pop() == (103, 0, 0)
                assert time.monotonic() < end, "starved a poll or timer on the other ring"
            assert {quiet.pop(), quiet.pop()} == {(101, select.POLLIN, 0), (102, -errno.ETIME, 0)}
            assert os.eventfd_read(event) == 1
    finally:
        os.close(event)
        active.close()
        quiet.close()


def pending():
    """Common one-shot polling and relative timeouts, also run directly on Linux."""
    ring = Ring(8)
    event = os.eventfd(0, os.EFD_NONBLOCK)
    alias = os.dup(event)
    r, w = os.pipe()
    slow = (word * 2)(10, 0)
    fast = (word * 2)(0, 20_000_000)
    tag = 0xFEDCBA9987654321

    def cancelled(remove, original):
        ring.push(remove, 0x43, buf=original)
        assert ring.submit(1, 2) == 1
        assert sorted([ring.pop(), ring.pop()]) == sorted([(0x43, 0, 0), (original, -errno.ECANCELED, 0)])
        ring.push(remove, 0x42, buf=original)
        assert ring.submit(1, 1) == 1 and ring.pop() == (0x42, -errno.ENOENT, 0)

    try:
        ring.push(6, 1, event, op_flags=select.POLLOUT)
        ring.push(6, tag, event, op_flags=select.POLLIN)
        assert ring.submit(2, 1) == 2 and ring.pop() == (1, select.POLLOUT, 0)
        # The old description stays live independently of the number.
        os.dup2(r, event)
        os.eventfd_write(alias, 1)
        assert ring.submit(0, 1) == 0 and ring.pop() == (tag, select.POLLIN, 0)
        assert os.eventfd_read(alias) == 1
        ring.push(6, 3, event, op_flags=select.POLLIN)
        assert ring.submit(1) == 1
        os.write(w, b"!")
        assert ring.submit(0, 1) == 0 and ring.pop() == (3, select.POLLIN, 0)
        assert os.read(event, 1) == b"!"
        for remove in (7, 14):
            ring.push(6, tag, r, op_flags=select.POLLIN)
            assert ring.submit(1) == 1
            cancelled(remove, tag)
        for remove in (12, 14):
            ring.push(11, tag, buf=addr(slow), length=1)
            assert ring.submit(1) == 1
            cancelled(remove, tag)
        start = time.monotonic()
        ring.push(11, tag, buf=addr(fast), length=1)
        assert ring.submit(1, 1) == 1
        assert ring.pop() == (tag, -errno.ETIME, 0)
        assert 0.01 < time.monotonic() - start < 2
        ring.push(11, tag, offset=2, buf=addr(slow), length=1)
        assert ring.submit(1) == 1
        ring.push(0, 1)
        assert ring.submit(1, 1) == 1 and ring.pop() == (1, 0, 0)
        ring.push(0, 2)
        assert ring.submit(1, 2) == 1
        assert sorted([ring.pop(), ring.pop()]) == [(2, 0, 0), (tag, 0, 0)]
        ring.push(6, tag, r, op_flags=select.POLLIN)
        assert ring.submit(1) == 1
        os.close(w)
        w = -1
        assert ring.submit(0, 1) == 0 and ring.pop() == (tag, select.POLLHUP, 0)
    finally:
        ring.close()
        for fd in (alias, event, r, w):
            if fd >= 0:
                os.close(fd)


def updated_waits():
    ring = Ring(16)
    trigger = os.eventfd(0, os.EFD_NONBLOCK)
    keep = os.dup(trigger)
    replacement = os.eventfd(0, os.EFD_NONBLOCK)
    tag, other = 0x8000000000000034, 0xFFFFFFFF00000000
    slow = (word * 2)(15, 0)
    short = (word * 2)(0, 40_000_000)

    def results(*expected):
        assert ring.submit(1, len(expected)) == 1
        actual = [ring.pop() for _ in expected]
        assert sorted(actual) == sorted((k, v, 0) for k, v in expected), (actual, expected)

    def arm(key, fd=keep):
        ring.push(6, key, fd, op_flags=select.POLLIN)
        assert ring.submit(1) == 1

    def timer(key, count=0):
        ring.push(11, key, offset=count, buf=addr(slow), length=1)
        assert ring.submit(1) == 1

    try:
        # Rename a live poll. Its old tag no longer finds it.
        arm(tag, trigger)
        ring.push(7, 1, buf=tag, offset=other, length=4)
        results((1, 0))
        ring.push(7, 2, buf=tag)
        results((2, -errno.ENOENT))
        os.dup2(replacement, trigger)
        # A reused descriptor must not select the retained poll.
        ring.push(14, 3, trigger, op_flags=2)
        results((3, -errno.ENOENT))
        ring.push(7, 4, buf=other, offset=tag, length=6, op_flags=select.POLLOUT)
        results((4, 0), (tag, select.POLLOUT))
        arm(tag)
        arm(tag)
        arm(other)
        ring.push(14, 5, keep, buf=tag, op_flags=1 | 2 | 16)
        results((5, 2), (tag, -errno.ECANCELED), (tag, -errno.ECANCELED))
        ring.push(14, 6, keep, op_flags=2)
        results((6, 0), (other, -errno.ECANCELED))
        ring.push(14, 7, keep, op_flags=1 | 2)
        results((7, 0))
        arm(tag)
        timer(other)
        ring.push(14, 8, length=6, op_flags=1 | 32)
        results((8, 1), (tag, -errno.ECANCELED))
        ring.push(14, 9, buf=tag, length=11, op_flags=16 | 32)
        results((9, -errno.ENOENT))
        arm(tag)
        ring.push(14, 10, op_flags=4)
        results((10, 2), (tag, -errno.ECANCELED), (other, -errno.ECANCELED))
        timer(tag, 2)
        ring.push(12, 11, buf=tag, offset=addr(short), op_flags=2)
        results((11, 0))
        ring.push(0, 12)
        results((12, 0))
        assert ring.submit(0, 1) == 0 and ring.pop() == (tag, -errno.ETIME, 0)
        ring.push(12, 13, buf=tag, offset=addr(short), op_flags=2)
        results((13, -errno.ENOENT))
        ring.push(14, 14, op_flags=2)
        results((14, -errno.EBADF))
        ring.push(14, 15, keep, op_flags=2 | 4)
        results((15, -errno.EINVAL))
        ring.push(12, 16, buf=tag, op_flags=2)
        results((16, -errno.EFAULT))
        ring.push(7, 17, buf=tag, length=4, op_flags=select.POLLIN)
        results((17, -errno.EINVAL))
    finally:
        ring.close()
        for fd in (trigger, keep, replacement):
            os.close(fd)


def periodic_timeouts(guest=False):
    period = (word * 2)(0, 12_000_000)
    long = (word * 2)(0, 150_000_000)
    ring = Ring(8, CQE32)
    try:
        for flags, count in ((64, 3), (64 | 32, 1)):
            ring.push(11, 10, length=1, buf=addr(period), op_flags=flags, offset=count)
            ring.push(0, 11)
            assert ring.submit(2, 1) == 2 and ring.pop() == (11, 0, 0)
            for left in reversed(range(count)):
                assert ring.submit(0, 1) == 0
                event = ring.pop()
                assert event == (10, -errno.ETIME, 2 if left else 0), event
            ring.push(12, 12, buf=10)
            assert ring.submit(1, 1) == 1 and ring.pop() == (12, -errno.ENOENT, 0)
        ring.push(11, 13, length=1, buf=addr(long), op_flags=64)
        assert ring.submit(1, 1) == 1 and ring.pop() == (13, -errno.ETIME, 2)
        ring.push(12, 14, buf=13)
        assert ring.submit(1, 2) == 1
        # Scheduling can delay the remove past one or more periods.
        # Accept only preceding ETIME|MORE records for this timer.
        first = ring.pop()
        for _ in range(ring.capacity - 2):
            if first != (13, -errno.ETIME, 2):
                break
            limit = (word * 2)(2, 0)
            args = (word * 3)(0, 8, addr(limit))
            assert syscall(426, ring.fd, 0, 2, 9, addr(args), 24) == 0
            first = ring.pop()
        terminal = sorted((first, ring.pop()))
        assert terminal == [(13, -errno.ECANCELED, 0), (14, 0, 0)], terminal
        assert ring.read(ring.cq[0]) == ring.read(ring.cq[1])
        ring.push(11, 15, length=1, buf=addr(period), op_flags=64 | 1)
        assert ring.submit(1, 1) == 1 and ring.pop() == (15, -errno.EINVAL, 0)
    finally:
        ring.close()
    if guest:
        tiny = Ring(1)
        try:
            immediate = (word * 2)()
            tiny.push(11, 51, length=1, buf=addr(immediate), op_flags=64)
            assert tiny.submit(1) == 1
            until = time.monotonic() + 2
            while not tiny.read(tiny.cq[4]):
                assert time.monotonic() < until
                time.sleep(.002)
            assert tiny.read(tiny.cq[4]) == 1
            for _ in range(tiny.capacity):
                assert tiny.pop() == (51, -errno.ETIME, 2)
            tiny.push(12, 52, buf=51)
            assert tiny.submit(1, 1) == 1 and tiny.pop() == (52, -errno.ENOENT, 0)
        finally:
            tiny.close()


def wait_limits():
    ring = Ring(32)
    trigger = os.eventfd(0, os.EFD_NONBLOCK)
    notify = os.eventfd(0, os.EFD_NONBLOCK)
    wait = (word * 2)(0, 40_000_000)
    invalid = (word * 2)(0, 1_000_000_000)
    try:
        item = c.c_int(notify)
        syscall(427, ring.fd, 7, addr(item), 1)
        ring.push(6, 11, trigger, op_flags=select.POLLIN)
        ring.push(6, 12, trigger, op_flags=select.POLLOUT)
        assert ring.submit(2) == 2 and ring.pop() == (12, select.POLLOUT, 0)
        assert not select.select([notify], [], [], .01)[0]
        os.eventfd_write(trigger, 1)
        assert ring.submit(0, 1) == 0 and ring.pop() == (11, select.POLLIN, 0)
        assert not select.select([notify], [], [], .01)[0]
        assert os.eventfd_read(trigger) == 1
        ring.push(11, 13, buf=addr(wait), length=1)
        assert ring.submit(1, 1) == 1 and ring.pop() == (13, -errno.ETIME, 0)
        assert not select.select([notify], [], [], .01)[0]
        syscall(427, ring.fd, 5, 0, 0)
        syscall(427, ring.fd, 4, addr(item), 1)
        ring.push(11, 14, buf=addr(wait), length=1)
        assert ring.submit(1) == 1
        assert select.select([notify], [], [], 2)[0] == [notify]
        assert os.eventfd_read(notify) == 1 and ring.pop() == (14, -errno.ETIME, 0)
        syscall(427, ring.fd, 5, 0, 0)
        ring.push(6, 20, trigger, length=2, op_flags=1)
        ring.push(6, 21, -1, op_flags=1)
        ring.push(11, 22, length=1)
        ring.push(11, 23, length=1, buf=addr(invalid))
        ring.push(11, 24, length=1, buf=addr(wait), op_flags=12)
        ring.push(14, 25, op_flags=2)
        ring.push(7, 26, length=1)
        assert ring.submit(7, 7) == 7
        errors = [errno.EINVAL, errno.EBADF, errno.EFAULT, errno.EINVAL, errno.EINVAL, errno.EBADF, errno.EINVAL]
        for i, err in enumerate(errors):
            assert ring.pop() == (20 + i, -err, 0)
        for i in range(3):
            for j in range(32):
                ring.push(6, i * 32 + j, trigger, length=int(i == 2), op_flags=select.POLLIN)
            assert ring.submit(32) == 32
        # 64 ordinary polls, 32 multishot and 16 poll/deadline pairs.
        slow = (word * 2)(20, 0)
        for j in range(16):
            ring.push(6, 96 + j, trigger, flags=4, op_flags=select.POLLIN)
            ring.push(15, 112 + j, length=1, buf=addr(slow))
        assert ring.submit(32) == 32
        other = Ring(2)
        try:
            other.push(6, 555, trigger, op_flags=select.POLLIN)
            assert other.submit(1, 1) == 1 and other.pop() == (555, -errno.EAGAIN, 0)
            ring.close()
            ring = None
            # Registration also checks the lifetime locks.
            syscall(427, other.fd, 4, addr(item), 1)
            other.push(6, 556, trigger, op_flags=select.POLLIN)
            assert other.submit(1) == 1
            os.eventfd_write(trigger, 1)
            assert other.submit(0, 1) == 0 and other.pop() == (556, select.POLLIN, 0)
        finally:
            other.close()
    finally:
        if ring is not None:
            ring.close()
        os.close(trigger)
        os.close(notify)


def liburing(indexed=False, guest=True):
    # Use the distribution's normal C wrapper where it is installed.
    try:
        api = c.CDLL("liburing-ffi.so.2")
    except OSError:
        return
    api.io_uring_get_sqe.restype = c.c_void_p
    buf = c.create_string_buffer(512)
    assert api.io_uring_queue_init(8, buf, 0) == 0
    fd = os.memfd_create("ring")
    try:
        if indexed:
            if not hasattr(api, "io_uring_close_ring_fd"):
                return
            assert api.io_uring_register_ring_fd(buf) == 1
            assert api.io_uring_close_ring_fd(buf) == 1
        out = c.c_void_p()
        timeout = (word * 2)(0, 10_000_000)
        assert api.io_uring_wait_cqe_timeout(buf, c.byref(out), timeout) == -errno.ETIME
        api.io_uring_get_probe_ring.restype = c.c_void_p
        probe = c.c_void_p(api.io_uring_get_probe_ring(buf))
        assert probe.value
        try:
            assert api.io_uring_opcode_supported(probe, 1)
            assert api.io_uring_opcode_supported(probe, 23)
            if guest:
                assert not api.io_uring_opcode_supported(probe, 30)
            assert api.io_uring_opcode_supported(probe, 31)
            assert api.io_uring_opcode_supported(probe, 32)
        finally:
            api.io_uring_free_probe(probe)
        files = (c.c_int * 1)(fd)
        assert api.io_uring_register_files(buf, files, 1) == 0
        os.write(fd, b"hello")
        data = c.create_string_buffer(6)
        vec = (word * 2)(addr(data), 5)
        for i in range(64):
            sqe = c.c_void_p(api.io_uring_get_sqe(buf))
            assert sqe.value
            api.io_uring_prep_readv(sqe, 0 if i % 2 else fd, vec, 1, word(0))
            if i % 2:
                api.io_uring_sqe_set_flags(sqe, 1)
            api.io_uring_sqe_set_data64(sqe, word(i))
            assert api.io_uring_submit_and_wait(buf, 1) == 1
            out = c.c_void_p()
            assert api.io_uring_wait_cqe(buf, c.byref(out)) == 0
            assert struct.unpack("<QiI", c.string_at(out.value, 16)) == (i, 5, 0)
            assert data.value == b"hello"
            api.io_uring_cqe_seen(buf, out)
        assert api.io_uring_unregister_files(buf) == 0
        if hasattr(api, "io_uring_sqe_set_buf_group"):
            api.io_uring_setup_buf_ring.restype = c.c_void_p
            error = c.c_int()
            pool = c.c_void_p(api.io_uring_setup_buf_ring(buf, 8, 21, 0, c.byref(error)))
            assert pool.value, error.value
            try:
                slots = c.create_string_buffer(40)
                for i in range(8):
                    api.io_uring_buf_ring_add(pool, c.c_void_p(addr(slots)+5*i), 5, 80+i, 7, i)
                api.io_uring_buf_ring_advance(pool, 8)
                for i in range(8):
                    assert api.io_uring_buf_ring_available(buf, pool, 21) == 8-i
                    sqe = c.c_void_p(api.io_uring_get_sqe(buf))
                    assert sqe.value
                    api.io_uring_prep_read(sqe, fd, None, 0, word(0))
                    api.io_uring_sqe_set_flags(sqe, 32)
                    api.io_uring_sqe_set_buf_group(sqe, 21)
                    api.io_uring_sqe_set_data64(sqe, word(i))
                    assert api.io_uring_submit_and_wait(buf, 1) == 1
                    out = c.c_void_p()
                    assert api.io_uring_wait_cqe(buf, c.byref(out)) == 0
                    assert struct.unpack("<QiI", c.string_at(out.value, 16)) == (i, 5, 1 | ((80+i)<<16))
                    api.io_uring_cqe_seen(buf, out)
                assert slots.raw == b"hello"*8
                assert api.io_uring_buf_ring_available(buf, pool, 21) == 0
            finally:
                assert api.io_uring_free_buf_ring(buf, pool, 8, 21) == 0
        if indexed:
            assert api.io_uring_unregister_ring_fd(buf) == 1
    finally:
        api.io_uring_queue_exit(buf)
        os.close(fd)


if __name__ == "__main__":
    # The runsc comparison expects a base setup with no SQPOLL or IOPOLL.
    # Linux accepts additional setup flags, so compare the wait ABI separately.
    if sys.argv[1:] != ["linux"]:
        common()
    if sys.argv[1:] in (["linux"], ["guest"]):
        indexed = ring_indices(sys.argv[1:] == ["guest"])
        layouts(sys.argv[1:] == ["guest"])
        nop_batches()
        readv_batches(sys.argv[1:] == ["guest"])
        readv_destinations(sys.argv[1:] == ["guest"])
        skipped()
        linked(sys.argv[1:] == ["guest"])
        timed_enter(sys.argv[1:] == ["guest"])
        ring_clocks()
        truncate(sys.argv[1:] == ["guest"])
        file_ranges(sys.argv[1:] == ["guest"])
        file_metadata(sys.argv[1:] == ["guest"])
        file_attributes(sys.argv[1:] == ["guest"])
        file_slots(sys.argv[1:] == ["guest"])
        resources(sys.argv[1:] == ["guest"])
        provided_buffers(sys.argv[1:] == ["guest"])
        buffer_ring(sys.argv[1:] == ["guest"])
        registered_buffers(sys.argv[1:] == ["guest"])
        pending()
        updated_waits()
        synchronous_cancel()
        linked_timers()
        multishot_polls()
        allocation_ranges()
        periodic_timeouts(sys.argv[1:] == ["guest"])
    if sys.argv[1:] == ["linux"]:
        liburing(guest=False)
        if indexed:
            liburing(True, guest=False)
    if sys.argv[1:] == ["guest"]:
        busy_peer()
        readv_callers()
        guest()
        wait_limits()
        registered()
        counters()
        liburing()
        if indexed:
            liburing(True)
