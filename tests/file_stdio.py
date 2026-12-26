"""Redirect standard streams without changing the open description."""
import errno
import os


def drain():
    a = bytearray(1)
    b = bytearray(4)
    assert os.read(0, 1) == b"a"
    assert os.readv(0, [a, b]) == 5
    assert a + b == b"bcdef"
    assert os.read(0, 1) == b""


def emit():
    assert os.write(1, b"ab") == 2
    assert os.writev(2, [b"cd", b"ef"]) == 4


saved = [os.dup(i) for i in range(3)]
for fd in (os.memfd_create("stdio"), os.open("/tmp/stdio", os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)):
    for slot in range(3):
        os.dup2(fd, slot)
    emit()
    assert os.lseek(fd, 0, os.SEEK_CUR) == 6
    os.lseek(fd, 0, os.SEEK_SET)
    os.close(fd)
    drain()
    assert os.lseek(2, 0, os.SEEK_CUR) == 6

reader, writer = os.pipe()
os.dup2(reader, 0)
os.dup2(writer, 1)
os.dup2(writer, 2)
os.close(reader)
os.close(writer)
emit()
os.close(1)
os.close(2)
drain()

os.dup2(saved[1], 1)
os.dup2(saved[2], 2)
reader, writer = os.pipe()
os.dup2(writer, 1)
os.close(reader)
os.close(writer)
try:
    os.write(1, b"broken")
except BrokenPipeError:
    pass
else:
    raise AssertionError("missing SIGPIPE")
os.close(1)
try:
    os.write(1, b"closed")
except OSError as e:
    assert e.errno == errno.EBADF, e
else:
    raise AssertionError("write to a closed descriptor succeeded")

for slot, fd in enumerate(saved):
    os.dup2(fd, slot)
    os.close(fd)
print("standard streams passed")
