"""Script executed under runb by test_guest_fuse_parallel, no host FUSE."""
import concurrent.futures
import ctypes
import errno
import os
import select
import socket
import struct
import sys
import time

if not os.uname().release.endswith("-bvisor"):
    raise SystemExit("Run with ./runb --fuse do python3 -ISB - < tests/guest_fuse.py")

libc = ctypes.CDLL(None, use_errno=True)
mount = b"/tmp/concurrent"
os.mkdir(mount)
device = os.open("/dev/fuse", os.O_RDWR)
opts = f"fd={device},rootmode=40000,user_id=0,group_id=0,default_permissions".encode()
assert libc.mount(b"test", mount, b"fuse.demo", 6, opts) == 0, ctypes.get_errno()


def receive(op):
    while True:
        assert select.select([device], [], [], 2)[0], f"missing request {op}"
        packet = os.read(device, 132096)
        length, opcode, unique, node, uid, gid, tid = struct.unpack_from("<IIQQIII", packet)
        assert len(packet) == length and unique
        if opcode == 2:
            continue
        assert opcode == op and uid == gid == 0, (op, opcode, node, uid, gid)
        if opcode != 18:
            assert tid
        return unique, packet[40:]


def reply(unique, body=b"", code=0):
    header = struct.pack("<IiQ", len(body) + 16, -code, unique)
    assert os.writev(device, [header, body]) == len(header) + len(body)


def entry(node, mode):
    payload = bytearray(128)
    struct.pack_into("<Q", payload, 0, node)
    struct.pack_into("<QQ", payload, 40, node, 2**24)
    struct.pack_into("<II", payload, 100, mode, 1)
    return payload


def read_request():
    unique, data = receive(15)
    fh, offset, size = struct.unpack_from("<QQI", data)
    assert fh == 42
    return unique, offset, size


unique, init = receive(26)
assert struct.unpack_from("<I", init, 12)[0] & (1 << 22)
response = bytearray(64)
struct.pack_into("<IIIIHHIIH", response, 0, 7, 31, 131072, 0x400021, 16, 12, 131072, 1, 32)
reply(unique, response)
with concurrent.futures.ThreadPoolExecutor(18) as pool:
    opened = pool.submit(os.open, mount + b"/data", os.O_RDWR)
    unique, _ = receive(3)
    reply(unique, bytes(16) + entry(1, 0o40755)[40:])
    unique, name = receive(1)
    assert name == b"data\0"
    reply(unique, entry(2, 0o100644))
    unique, _ = receive(14)
    reply(unique, struct.pack("<QII", 42, 0, 0))
    fd = opened.result(2)
    # The backing marker is a socket. File cache hints must use the
    # regular file represented by the handle and send no daemon IO.
    assert libc.syscall(187, fd, 0, 32) == 0, ctypes.get_errno()
    os.posix_fadvise(fd, 0, 32, os.POSIX_FADV_WILLNEED)
    if "--compat" in sys.argv:
        # A receiving process can land a file in an arbitrary slot.
        left, right = socket.socketpair()
        socket.send_fds(left, [b"!"], [fd])
        _, [received], _, _ = socket.recv_fds(right, 1, 1)
        alias = os.dup2(received, 31)
        closing = pool.submit(os.close, received)
        unique, _ = receive(25)
        reply(unique)
        closing.result(2)
        left.close()
        right.close()
    else:
        alias = os.dup(fd)
        if fd >= 512:
            assert 512 <= alias < 1024
            try:
                os.dup2(fd, 31)
            except OSError as exc:
                assert exc.errno == errno.EOPNOTSUPP
            else:
                raise AssertionError("virtual file escaped the dispatch range")
    # Exercise native files both inside and outside the dispatch range
    # while a mount has live descriptors. No FUSE packets should arrive.
    ordinary = os.memfd_create("ordinary")
    if fd >= 512:
        os.dup2(ordinary, 767)
        assert os.write(767, b"plain") == 5 and os.pread(ordinary, 5, 0) == b"plain"
        os.close(767)
    assert os.pwrite(ordinary, b"native", 0) == 6 and os.pread(ordinary, 6, 0) == b"native"
    os.close(ordinary)
    assert libc.umount2(mount, 0) == -1 and ctypes.get_errno() == errno.EBUSY

    # Reply in reverse order. Neither the file offset nor another
    # caller's buffer should be affected by a positional read.
    jobs = [pool.submit(os.pread, fd, 7, i * 10) for i in range(16)]
    packets = [read_request() for _ in jobs]
    assert len({p[0] for p in packets}) == len(jobs)
    for unique, offset, size in packets[::-1]:
        reply(unique, bytes([offset]) * size)
    for i, job in enumerate(jobs):
        assert job.result(2) == bytes([i * 10]) * 7
    assert os.lseek(fd, 0, os.SEEK_CUR) == 0

    first = pool.submit(os.read, fd, 3)
    unique, offset, size = read_request()
    assert (offset, size) == (0, 3)
    second = pool.submit(os.read, alias, 2)
    assert not select.select([device], [], [], .05)[0]
    reply(unique, b"abc")
    unique, offset, size = read_request()
    assert (offset, size) == (3, 2)
    reply(unique, b"de")
    assert first.result(2) == b"abc" and second.result(2) == b"de"
    contents = bytes(range(256)) * 512
    buffers = [bytearray(50000), bytearray(81072)]
    # Even when the first entry fills the entire request, the last
    # address must be checked before the daemon sees a file operation.
    page = ctypes.create_string_buffer(len(contents))
    vec = (ctypes.c_ulong * 4)(ctypes.addressof(page), len(contents), -1, 0)
    for nr in (19, 20, 295, 296):
        def invalid_vector():
            rc = libc.syscall(nr, alias, vec, 2, 0, 0)
            return rc, ctypes.get_errno()
        assert pool.submit(invalid_vector).result(2) == (-1, errno.EFAULT)
    assert os.lseek(fd, 0, os.SEEK_CUR) == 5
    work = pool.submit(os.preadv, fd, buffers, 1024)
    unique, offset, size = read_request()
    assert (offset, size) == (1024, len(contents))
    reply(unique, contents)
    assert work.result(2) == len(contents) and b"".join(buffers) == contents
    work = pool.submit(os.pwritev, alias, buffers, 2048)
    unique, data = receive(16)
    assert struct.unpack_from("<QQI", data) == (42, 2048, len(contents))
    assert data[40:] == contents
    reply(unique, struct.pack("<II", len(contents), 0))
    assert work.result(2) == len(contents)
    assert os.lseek(fd, 0, os.SEEK_CUR) == 5
    work = pool.submit(os.fsync, fd)
    unique, _ = receive(20)
    reply(unique, code=errno.EIO)
    assert work.exception(2).errno == errno.EIO
    work = pool.submit(os.write, fd, b"x")
    unique, _ = receive(16)
    reply(unique, bytes(8))
    assert work.exception(2).errno == errno.EIO
    assert os.lseek(fd, 0, os.SEEK_CUR) == 5
    try:
        os.stat("child", dir_fd=fd)
    except OSError as exc:
        assert exc.errno == errno.ENOTDIR
    else:
        raise AssertionError("relative path resolved under a regular file")

    for slot in [fd, alias]:
        closed = pool.submit(os.close, slot)
        unique, _ = receive(25)
        reply(unique)
        closed.result(2)
    unique, _ = receive(18)
    reply(unique)

# When the client exits during OPEN, the daemon still needs RELEASE.
pid = os.fork()
if not pid:
    os.open(mount + b"/cancel", os.O_RDONLY)
    os._exit(1)
unique, _ = receive(3)
reply(unique, bytes(16) + entry(1, 0o40755)[40:])
unique, _ = receive(1)
reply(unique, entry(3, 0o100644))
unique, _ = receive(14)
os.kill(pid, 9)
assert os.waitpid(pid, 0)[1] == 9
reply(unique, struct.pack("<QII", 1001, 0, 0))
unique, data = receive(18)
assert struct.unpack_from("<Q", data)[0] == 1001
reply(unique)
assert libc.umount2(mount, 0) == 0, ctypes.get_errno()
os.close(device)
# A daemon that disappears after OPEN must not turn subsequent reads into
# a successful EOF. Descriptors and aliases must remain stale on remount.
device = os.open("/dev/fuse", os.O_RDWR)
opts = f"fd={device},rootmode=40000,user_id=0,group_id=0".encode()
assert libc.mount(b"test", mount, b"fuse.demo", 6, opts) == 0
unique, _ = receive(26)
reply(unique, response)
with concurrent.futures.ThreadPoolExecutor(2) as pool:
    opened = pool.submit(os.open, mount + b"/data", os.O_RDONLY)
    unique, _ = receive(1)
    reply(unique, entry(2, 0o100644))
    unique, _ = receive(14)
    reply(unique, struct.pack("<QII", 42, 0, 0))
    fd = opened.result(2)
    alias = os.dup(fd)
    directory = pool.submit(os.open, mount, os.O_RDONLY | os.O_DIRECTORY)
    unique, _ = receive(3)
    reply(unique, bytes(16) + entry(1, 0o40755)[40:])
    unique, _ = receive(27)
    reply(unique, struct.pack("<QII", 43, 0, 0))
    old_dir = directory.result(2)
    reader = pool.submit(os.read, fd, 1024)
    read_request()
    os.close(device)
    assert reader.exception(2).errno == errno.ENOTCONN
    for slot in (fd, alias):
        for call, args in ((os.read, (slot, 1)), (os.fstat, (slot,))):
            try:
                call(*args)
            except OSError as exc:
                assert exc.errno == errno.ENOTCONN, exc
            else:
                raise AssertionError("stale FUSE handle succeeded")
        if slot == fd:
            assert libc.umount2(mount, 0) == 0
        os.close(slot)

# Honor the smaller of the mount's read limit and INIT's max_pages.
# Overreporting a read must break the connection without a partial copy.
device = os.open("/dev/fuse", os.O_RDWR)
opts = f"fd={device},user_id=0,group_id=0,max_read=8192".encode()
assert libc.mount(b"test", mount, b"fuse.demo", 6, opts) == 0
unique, _ = receive(26)
limited = response.copy()
struct.pack_into("<H", limited, 28, 3)
reply(unique, limited)
try:
    os.stat("child", dir_fd=old_dir)
except OSError as exc:
    assert exc.errno == errno.ENOTCONN, exc
else:
    raise AssertionError("old directory descriptor reached a replacement mount")
os.close(old_dir)
with concurrent.futures.ThreadPoolExecutor(1) as pool:
    opened = pool.submit(os.open, mount + b"/data", os.O_RDWR)
    unique, _ = receive(1)
    reply(unique, entry(2, 0o100644))
    unique, _ = receive(14)
    reply(unique, struct.pack("<QII", 42, 0, 0))
    fd = opened.result(2)
    work = pool.submit(os.write, fd, bytes(16384))
    unique, data = receive(16)
    assert len(data) == 40 + 12288
    reply(unique, struct.pack("<II", 12288, 0))
    assert work.result(2) == 12288
    scratch = bytearray(16384)
    work = pool.submit(os.readv, fd, [scratch])
    unique, offset, size = read_request()
    assert (offset, size) == (12288, 8192)
    reply(unique, b"x" * (size + 1))
    assert work.exception(2).errno == errno.ENOTCONN
    assert not any(scratch)
    os.close(fd)
assert libc.umount2(mount, 0) == 0
os.close(device)

if "--stress" in sys.argv:
    # Reusing the same device slot must not carry data, queued responses
    # or client handles from earlier mounts into later ones.
    before = len(os.listdir("/proc/self/fd"))
    with concurrent.futures.ThreadPoolExecutor(1) as pool:
        for i in range(128):
            device = os.open("/dev/fuse", os.O_RDWR)
            opts = f"fd={device},user_id=0,group_id=0".encode()
            assert libc.mount(b"test", mount, b"fuse.demo", 6, opts) == 0
            unique, _ = receive(26)
            reply(unique, response)
            check = pool.submit(os.stat, mount)
            unique, _ = receive(3)
            reply(unique, bytes(16) + entry(100 + i, 0o40755)[40:])
            assert check.result(2).st_ino == 100 + i
            assert libc.umount2(mount, 0) == 0
            os.close(device)
    assert len(os.listdir("/proc/self/fd")) == before
    print("128 remounts passed")

    # Full queue, replies arriving out of order and an unresponsive daemon.
    device = os.open("/dev/fuse", os.O_RDWR)
    opts = f"fd={device},rootmode=40000,user_id=0,group_id=0".encode()
    assert libc.mount(b"test", mount, b"fuse.demo", 6, opts) == 0
    unique, _ = receive(26)
    reply(unique, response)
    with concurrent.futures.ThreadPoolExecutor(72) as pool:
        jobs = [pool.submit(os.stat, mount) for _ in range(72)]
        batch = [receive(3)[0] for _ in range(16)]
        end = time.monotonic() + 5
        while sum(job.done() for job in jobs) < 8 and time.monotonic() < end:
            time.sleep(.01)
        rejected = [job.exception().errno for job in jobs if job.done()]
        assert rejected == [errno.EAGAIN] * 8, rejected
        for n in range(4):
            if n:
                batch = [receive(3)[0] for _ in range(16)]
            for unique in reversed(batch):
                reply(unique, bytes(16) + entry(1, 0o40755)[40:])
        assert sum(job.result().st_ino == 1 for job in jobs if not job.exception(2)) == 64
        start = time.monotonic()
        blocked = pool.submit(os.stat, mount)
        receive(3)
        assert os.stat("/bin/sh").st_size and time.monotonic() < start + 2
        assert blocked.exception(35).errno == errno.ENOTCONN
        assert 29 <= time.monotonic() - start < 36
    assert libc.umount2(mount, 0) == 0
    os.close(device)
    print("queue and timeout passed")
os.rmdir(mount)
print("parallel FUSE passed")
