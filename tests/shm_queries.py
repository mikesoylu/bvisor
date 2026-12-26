"""Private shared memory status under fixed IDs, also runnable against Linux."""
import ctypes as c
import errno
import os
from pathlib import Path
import struct
import sys


if len(sys.argv) == 1:
    os.execvp("unshare", ["unshare", "--user", "--map-root-user", "--ipc", "--pid", "--fork",
                          "--mount-proc", "setpriv", "--bounding-set=-all", "--no-new-privs",
                          sys.executable, "-ISB", __file__, "linux"])

lib = c.CDLL(None, use_errno=True)
lib.shmat.restype = c.c_void_p
segments = [lib.shmget(0, 4097, 0o600) for _ in range(40)]
assert all(i >= 0 for i in segments), c.get_errno()
last = segments[-1]
index = last & 32767
child = os.fork()
if not child:
    assert lib.shmat(last, None, 0) != c.c_void_p(-1).value
    os._exit(0)
assert os.waitpid(child, 0) == (child, 0)


def query(segment, op, size, expected):
    buf = c.create_string_buffer(b"\xab" * 128, 128)
    result = lib.syscall(31, segment, op, buf)
    assert result == expected, (op, result, c.get_errno(), expected)
    assert buf.raw[size:] == b"\xab" * (128 - size)
    return buf


for op in (2, 3, 13, 14, 15):
    buf = c.create_string_buffer(112)
    assert lib.syscall(31, -1, op, buf) == -1 and c.get_errno() == errno.EINVAL, op
    assert lib.syscall(31, last, op, None) == -1 and c.get_errno() == errno.EFAULT, op
for op in (2, 13, 15):
    # STAT and STAT_ANY accept an index with high sequence bits.
    record = query(last if op == 2 else index | 32768, op, 112, 0 if op == 2 else last)
    assert struct.unpack_from("=IIII", record, 4) == (os.getuid(), os.getgid()) * 2
    assert struct.unpack_from("=I", record, 20)[0] == 0o600
    assert struct.unpack_from("=Q", record, 48)[0] == 4097
    assert struct.unpack_from("=IIQ", record, 80) == (os.getpid(), child, 0)

info = query(0, 3, 72, index)
for offset, path in ((0, "shmmax"), (16, "shmmni"), (32, "shmall")):
    assert struct.unpack_from("=Q", info, offset)[0] == int(Path("/proc/sys/kernel", path).read_text())
usage = query(0, 14, 48, index)
assert struct.unpack_from("=I4xQ", usage) == (40, 80)

# Root without CAP_IPC_OWNER still needs read permission for STAT.
struct.pack_into("=I", record, 20, 0)
assert lib.shmctl(last, 1, record) == 0, c.get_errno()
for op in (2, 13):
    assert lib.shmctl(last, op, record) == -1 and c.get_errno() == errno.EACCES
record = query(index, 15, 112, last)
assert struct.unpack_from("=I", record, 20)[0] == 0
if "filtered" in sys.argv:
    assert lib.syscall(31, index, c.c_ulong(0x10000000f), record) == -1 and c.get_errno() == errno.EACCES
for segment in segments:
    assert lib.shmctl(segment, 0, None) == 0
