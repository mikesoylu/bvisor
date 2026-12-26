"""A timer must not skip or duplicate a record in a shared directory."""
import ctypes as c
import errno
import fcntl
import sys
import os
import signal
import struct
import tempfile

lib = c.CDLL(None, use_errno=True)
ticks = 0


def tick(*args):
    global ticks
    ticks += 1


def scan(nr, directory, alias):
    records = []
    storage = c.create_string_buffer(40)
    ptr = c.byref(storage)
    while True:
        fd = directory if len(records) % 2 == 0 else alias
        size = lib.syscall(nr, fd, ptr, len(storage))
        if size == -1 and c.get_errno() == errno.EINTR:
            continue
        assert size >= 0, (size, c.get_errno())
        if size == 0:
            break
        assert size == struct.unpack_from("H", storage, 16)[0] and 24 <= size <= 40
        start = 18 if nr == 78 else 19
        records.append(storage.raw[start:size].split(b"\0", 1)[0])
    return records


with tempfile.TemporaryDirectory() as root:
    directory = os.open(root, os.O_DIRECTORY)
    if "high" in sys.argv:
        low = directory
        directory = fcntl.fcntl(low, fcntl.F_DUPFD_CLOEXEC, 520)
        os.close(low)
        alias = fcntl.fcntl(directory, fcntl.F_DUPFD_CLOEXEC, 520)
    else:
        alias = os.dup(directory)
    for i in range(256):
        os.close(os.open(str(i), os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory))
    expected = scan(217, directory, alias)
    assert len(expected) == 258 and len(set(expected)) == 258
    signal.signal(signal.SIGALRM, tick)
    signal.siginterrupt(signal.SIGALRM, False)
    signal.setitimer(signal.ITIMER_REAL, .00075, .00075)
    try:
        for nr in (78, 217) * 4:
            assert os.lseek(directory, 0, 0) == 0
            records = scan(nr, directory, alias)
            assert records == expected, (nr, len(records), set(expected) - set(records))
    finally:
        while True:
            try:
                signal.setitimer(signal.ITIMER_REAL, 0)
                break
            except OSError as err:
                if err.errno != errno.EINTR:
                    raise
    assert ticks > 0
    os.close(alias)
    os.close(directory)
print("directory signals passed")
