"""Exercise combined Linux file and semaphore splits with a live pthread."""
import ctypes
import errno
import os
import struct
import sys
import threading
import time


lib = ctypes.CDLL(None, use_errno=True)
undo, fs, files = 0x40000, 0x200, 0x400
expected = (fs, files, fs | files)
if "--denied" in sys.argv:
    for flags in expected:
        assert lib.unshare(undo | flags) == -1 and ctypes.get_errno() == errno.EPERM
    print("combined undo denied")
    sys.exit()


def add(amount):
    assert lib.semop(sem, struct.pack("=HhH", 0, amount, 4096), 1) == 0, ctypes.get_errno()


def settle(value):
    end = time.monotonic() + 2
    while True:
        current = lib.semctl(sem, 0, 12)
        if current == value:
            return
        assert time.monotonic() < end, (current, value)
        time.sleep(.001)


def split():
    add(2)
    assert lib.unshare(undo | flags) == 0, ctypes.get_errno()
    add(4)
    settle(7)
    assert os.umask(0o077) == 0o022
    os.close(fd)
    done.append(True)


sem = lib.semget(0, 1, 0o600)
assert sem >= 0
old = os.umask(0o022)
try:
    for flags in expected:
        done = []
        fd = os.open("/dev/null", os.O_RDONLY)
        add(1)
        worker = threading.Thread(target=split)
        worker.start()
        worker.join()
        assert done
        # The thread's new adjustment is gone. Its earlier increment
        # remains in the original list shared with this thread.
        settle(3)
        assert os.umask(0o022) == (0o022 if flags & fs else 0o077)
        if flags & files:
            os.fstat(fd)
            os.close(fd)
        else:
            try:
                os.fstat(fd)
            except OSError as exc:
                assert exc.errno == errno.EBADF
            else:
                raise AssertionError("unexpected private file table")
        assert lib.unshare(undo) == 0
        settle(0)
finally:
    os.umask(old)
    assert lib.semctl(sem, 0, 0) == 0
print("combined undo passed")
