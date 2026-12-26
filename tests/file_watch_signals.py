"""A timer firing during an update must not replay a successful mutation."""
import ctypes
import errno
import os
import select
import signal
import tempfile

lib = ctypes.CDLL(None, use_errno=True)
ticks = 0


def tick(*args):
    global ticks
    ticks += 1


def repeat(operation, *args):
    while True:
        ctypes.set_errno(0)
        rc = operation(*args)
        if rc == -1 and ctypes.get_errno() == errno.EINTR:
            continue
        assert rc >= 0, (operation.__name__, args[1:3], ctypes.get_errno())
        return rc


n = 512
with tempfile.TemporaryDirectory() as root, select.epoll() as queue:
    path = os.fsencode(root)
    notifier = lib.inotify_init1(os.O_NONBLOCK)
    event = os.eventfd(0, os.EFD_NONBLOCK)
    data = (ctypes.c_uint32 * 3)(select.EPOLLIN, 123, 456)
    assert notifier >= 0
    signal.signal(signal.SIGALRM, tick)
    signal.siginterrupt(signal.SIGALRM, False)
    signal.setitimer(signal.ITIMER_REAL, .00075, .00075)
    try:
        for _ in range(n):
            assert repeat(lib.epoll_ctl, queue.fileno(), 1, event, data) == 0
            assert repeat(lib.epoll_ctl, queue.fileno(), 2, event, None) == 0
            wd = repeat(lib.inotify_add_watch, notifier, path, 0x10000100)
            assert wd > 0
            assert repeat(lib.inotify_rm_watch, notifier, wd) == 0
    finally:
        while True:
            try:
                signal.setitimer(signal.ITIMER_REAL, 0)
                break
            except OSError as err:
                if err.errno != errno.EINTR:
                    raise
    assert ticks > 0
    os.close(event)
    os.close(notifier)
print("watch signals passed")
