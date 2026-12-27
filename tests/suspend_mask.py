"""Verify the live signal mask, interrupted return and sixth-word policy."""
import ctypes as c
import errno
import os
import signal
import sys

lib = c.CDLL(None, use_errno=True)
seen = []
blocked = {signal.SIGUSR2}
current = 1 << (signal.SIGUSR2 - 1)
ignored = (1 << (signal.SIGKILL - 1)) | (1 << (signal.SIGSTOP - 1))
signal.signal(signal.SIGALRM, lambda sig, frame: seen.append(sig))
signal.pthread_sigmask(signal.SIG_SETMASK, blocked)


def suspend(pointer, size, word, error):
    result = lib.syscall(130, pointer, c.c_ulong(size), 3, 4, 5, c.c_ulong(word))
    assert result == -1 and c.get_errno() == error, (result, c.get_errno(), error)


suspend(0, 7, 0, errno.EINVAL)
suspend(0, (1 << 32) | 8, 0, errno.EINVAL)
suspend(0, 8, 0, errno.EFAULT)
for restart in (False, True):
    signal.siginterrupt(signal.SIGALRM, not restart)
    for bits, word in ((current, 0), (current | ignored, 1 << 55), (current, 0x52425053)):
        mask = c.c_ulong(bits)
        if word == 0x52425053 and sys.argv[1] == "restricted":
            suspend(c.byref(mask), 8, word, errno.EACCES)
            continue
        seen.clear()
        signal.setitimer(signal.ITIMER_REAL, .05, 1)
        suspend(c.byref(mask), 8, word, errno.EINTR)
        signal.setitimer(signal.ITIMER_REAL, 0)
        assert seen == [signal.SIGALRM]
        assert signal.pthread_sigmask(signal.SIG_BLOCK, []) == blocked

    # A changed mask exposes a pending signal only during the wait.
    seen.clear()
    signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGALRM])
    os.kill(os.getpid(), signal.SIGALRM)
    mask = c.c_ulong(current)
    suspend(c.byref(mask), 8, 0, errno.EINTR)
    assert seen == [signal.SIGALRM]
    assert signal.pthread_sigmask(signal.SIG_SETMASK, blocked) == blocked | {signal.SIGALRM}
