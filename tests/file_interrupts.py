"""A signal restart must neither lose bytes nor advance a position twice."""
import fcntl
import os
import signal
import sys


def interrupt(signum, frame):
    pass


def exercise(name, steps, high):
    file = os.memfd_create("transfer")
    if high:
        os.dup2(file, 520)
        os.close(file)
        file = 520
    target = os.memfd_create("target")
    data = bytes(n % 253 + 1 for n in range(steps))
    if name in ("read", "readv", "seek", "copy", "sendfile"):
        assert os.write(file, data) == steps
        os.lseek(file, 0, os.SEEK_SET)
    if name in ("pwrite", "pwritev"):
        fcntl.fcntl(file, fcntl.F_SETFL, os.O_APPEND)
    signal.setitimer(signal.ITIMER_REAL, 0.002, 0.002)
    try:
        for i in range(steps):
            byte = data[i:i + 1]
            if name == "read":
                assert os.read(file, 1) == byte, (name, i)
            elif name == "readv":
                dest = bytearray(1)
                assert os.readv(file, [dest]) == 1 and dest == byte, (name, i)
            elif name == "seek":
                assert os.lseek(file, 1, os.SEEK_CUR) == i + 1, (name, i)
            elif name == "write":
                assert os.write(file, byte) == 1, (name, i)
            elif name == "writev":
                assert os.writev(file, [byte]) == 1, (name, i)
            elif name == "pwrite":
                assert os.pwrite(file, byte, 0) == 1, (name, i)
            elif name == "pwritev":
                assert os.pwritev(file, [byte], 0) == 1, (name, i)
            elif name == "copy":
                assert os.copy_file_range(file, target, 1) == 1, (name, i)
            elif name == "sendfile":
                assert os.sendfile(target, file, None, 1) == 1, (name, i)
            else:
                raise ValueError(name)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    result = target if name in ("copy", "sendfile") else file
    actual = os.pread(result, steps * 2, 0)
    assert actual == data, (name, len(actual), len(data))
    at = os.lseek(file, 0, os.SEEK_CUR)
    assert at == (0 if name in ("pwrite", "pwritev") else steps), (name, at)
    os.close(target)
    os.close(file)


signal.signal(signal.SIGALRM, interrupt)
signal.siginterrupt(signal.SIGALRM, False)
signal.pthread_sigmask(signal.SIG_UNBLOCK, [signal.SIGALRM])
for operation in ("read", "readv", "write", "writev", "seek", "pwrite", "pwritev", "copy", "sendfile"):
    exercise(operation, int(sys.argv[1]), "high" in sys.argv)
print("interrupted transfers passed")
