"""Reinstalling a caught handler, including raw mask and old-action copyout."""
import ctypes as c
import errno
import os
import signal
import sys
import threading

lib = c.CDLL(None, use_errno=True)
Action = c.c_ulong * 4
target = signal.SIGUSR2
seen = []


def change(data=None, old=None):
    n = lib.syscall(13, target, data, old, 8)
    assert n == 0, (n, c.get_errno())


def current():
    value = Action()
    change(None, value)
    return value


signal.signal(target, lambda n, frame: seen.append(n))
initial = current()
assert initial[0] > 1 and not initial[1] & 0x80000000
saved = initial[:]
invalid = (1 << (signal.SIGSTOP - 1)) | (1 << (signal.SIGKILL - 1))
assert not initial[3] & invalid
for i in range(int(sys.argv[1]) if len(sys.argv) == 2 else 48):
    initial[3] |= invalid
    change(initial, initial)
    assert initial[:] == saved
    change(initial)
if len(sys.argv) == 2:
    print("Repeated signal actions passed")
    sys.exit(0)
assert lib.syscall(13, target, initial, c.c_void_p(1), 8) == -1 and c.get_errno() == errno.EFAULT
assert current()[:] == saved
os.kill(os.getpid(), target)
assert seen == [target]

# Changes of flags, mask and restorer must reach the original thread.
for index, bit in ((1, 0x10000000), (2, 8), (3, 4)):
    different = Action(*saved)
    different[index] ^= bit
    old = Action()
    change(different, old)
    assert old[:] == saved and current()[:] == different[:]
    change(initial, old)
    assert old[:] == different[:] and current()[:] == saved

child = os.fork()
if not child:
    change(initial, initial)
    assert initial[:] == saved
    signal.signal(target, signal.SIG_IGN)
    assert current()[0] == 1
    os._exit(0)
assert os.waitpid(child, 0)[1] == 0 and current()[:] == saved

# Reinstalling an ignored action discards a pending blocked signal.
signal.pthread_sigmask(signal.SIG_BLOCK, {target})
change(Action(1, 0, 0, 0))
ignore = current()
assert ignore[0] == 1
os.kill(os.getpid(), target)
assert target in signal.sigpending()
change(ignore, ignore)
assert target not in signal.sigpending()
change(initial)
signal.pthread_sigmask(signal.SIG_UNBLOCK, {target})

# Shared dispositions and one-shot installs keep their native effects.
out = []


def worker():
    change(initial, initial)
    out.append(initial[:])
    one = Action(*saved)
    one[1] |= 0x80000000
    change(one)


thread = threading.Thread(target=worker)
thread.start()
thread.join()
assert out == [saved]
os.kill(os.getpid(), target)
assert seen == [target, target] and current()[0] == 0
print("Repeated signal actions passed")
