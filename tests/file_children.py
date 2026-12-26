"""A fork and a nested exec share one open description on the root."""
import os
import sys


def child(code):
    pid = os.fork()
    if pid == 0:
        code()
        os._exit(0)
    assert os.waitpid(pid, 0) == (pid, 0)


fd = os.open("/data", os.O_RDWR)
os.set_inheritable(fd, True)
os.unlink("/data")
program = """
import os, sys
fd = int(sys.argv[1])
assert os.fstat(fd).st_nlink == 0
assert os.lseek(fd, 0, 1) == 32
for i in range(32):
    assert os.pwrite(fd, b"B", 32 + i) == 1
    assert os.writev(fd, [b"C"]) == 1
"""


def worker():
    for _ in range(32):
        assert os.write(fd, b"A") == 1
    child(lambda: os.execl(sys.executable, sys.executable, "-ISB", "-c", program, str(fd)))


child(worker)
assert os.lseek(fd, 0, 1) == 64
assert os.pread(fd, 65, 0) == b"A" * 32 + b"C" * 32
os.close(fd)
print("child transfers passed")
