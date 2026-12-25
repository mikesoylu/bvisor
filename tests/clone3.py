"""Exercise clone3 translation from within a traced guest."""
import concurrent.futures
import ctypes as c
import errno
import mmap
import os
import select
import signal
import subprocess
import tempfile
import threading


lib = c.PyDLL(None, use_errno=True)
Args = c.c_ulong * 12


def clone(args, length=88):
    # Only single-threaded callers may return to Python in a child.
    return lib.syscall(435, args, c.c_ulong(length))


def refused(args, length, error):
    pid = clone(args, length)
    if pid == 0:
        os._exit(88)
    assert pid == -1 and c.get_errno() == error, (pid, c.get_errno(), error)


def validation():
    refused(None, 63, errno.EINVAL)
    refused(None, 64, errno.EFAULT)
    refused(None, 4097, errno.E2BIG)
    refused(Args(*([0] * 11 + [7])), 96, errno.E2BIG)
    refused(Args(0, 0, 0, 0, 65), 88, errno.EINVAL)
    refused(Args(0, 0, 0, 0, 17, 0, 4096), 88, errno.EINVAL)
    refused(Args(0x10000, 0, 0, 0, 17), 88, errno.EINVAL)
    refused(Args(0x100000000), 88, errno.ENOSYS)
    refused(Args(0x101000), 88, errno.EINVAL)
    output = c.c_int(-1)
    addr = c.addressof(output)
    refused(Args(0x101000, addr, 0, addr, signal.SIGCHLD), 88, errno.EINVAL)
    refused(Args(0x101000, 1, 0, addr, signal.SIGCHLD), 88, errno.EFAULT)
    assert output.value == -1
    for mask in (0x2000, 0x8000, 0x20000, 0x800000, 0x10000000, 0x20000000, 0x200000000):
        refused(Args(mask), 88, errno.EPERM)
    assert lib.syscall(101, 0, 0, 0, 0) == -1 and c.get_errno() == errno.EPERM


def outputs():
    for flag in (0x1000, 0x100000):
        output = c.c_int(-1)
        args = Args(flag, 0, 0, 0, signal.SIGCHLD)
        args[1 if flag == 0x1000 else 3] = c.addressof(output)
        pid = clone(args, 64)
        if pid == 0:
            os._exit(43)
        assert pid > 0
        if flag == 0x1000:
            assert select.select([output.value], [], [], 3)[0] == [output.value]
            os.close(output.value)
        else:
            assert output.value == pid
        assert os.waitpid(pid, 0) == (pid, 43 << 8)


def paired_outputs():
    # The return TID belongs to this PID namespace, even on exec --new-pidns.
    # The parent write must leave the child's private copy untouched.
    for length in (64, 80, 88, 96):
        handle = c.c_int(-1)
        parent = c.c_int(-1)
        child = c.c_int(-1)
        args = Args(0x1101000, c.addressof(handle), c.addressof(child), c.addressof(parent), signal.SIGCHLD)
        pid = clone(args, length)
        if not pid:
            os._exit(45 if child.value == os.getpid() and parent.value == handle.value == -1 else 98)
        assert pid > 0 and parent.value == pid and child.value == -1, (pid, c.get_errno(), parent.value)
        assert handle.value >= 0 and not os.get_inheritable(handle.value)
        assert select.select([handle.value], [], [], 3)[0] == [handle.value]
        os.close(handle.value)
        assert os.waitpid(pid, 0) == (pid, 45 << 8)

    # An unwritable parent_tid must not cancel creation or force a write.
    with mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE) as page:
        page[:4] = b"abcd"
        addr = c.addressof(c.c_char.from_buffer(page))
        assert lib.mprotect(c.c_void_p(addr), 4096, mmap.PROT_READ) == 0
        for target in (0, 1, addr):
            handle = c.c_int(-1)
            pid = clone(Args(0x101000, c.addressof(handle), 0, target, signal.SIGCHLD))
            if not pid:
                os._exit(41)
            assert pid > 0 and page[:4] == b"abcd"
            assert os.waitpid(pid, 0) == (pid, 41 << 8)
            os.close(handle.value)


def spawn(n, create):
    refused(None, 64, errno.EFAULT)
    handle, tid = c.c_int(-1), c.c_int(-1)
    flags = 0x101000 if n % 2 else 0
    args = Args(flags, c.addressof(handle), 0, c.addressof(tid), signal.SIGCHLD)
    pid = create(args, (64, 80, 88, 96)[n % 4], n)
    assert pid > 0, (pid, c.get_errno())
    if flags:
        assert tid.value == pid, (tid.value, pid)
        os.close(handle.value)
    assert os.waitpid(pid, 0) == (pid, n << 8)


def compile_spawn(path):
    # A raw clone bypasses CPython's fork hooks. Especially under
    # contention a child can deadlock on an inherited interpreter lock
    # before it even reaches os._exit. Exit from native code and let
    # ctypes release the GIL so the worker syscalls can overlap.
    subprocess.run(["cc", "-O2", "-fPIC", "-shared", "-x", "c", "-",
                    "-o", path], check=True, input=b"""
#define _GNU_SOURCE
#include <sys/syscall.h>
#include <unistd.h>
long spawn(const void *args, size_t size, int code) {
    long result = syscall(SYS_clone3, args, size);
    if (result == 0) _exit(code);
    return result;
}
""")
    create = c.CDLL(path, use_errno=True).spawn
    create.argtypes = (c.c_void_p, c.c_size_t, c.c_int)
    create.restype = c.c_long
    return create


def descendants():
    with tempfile.TemporaryDirectory() as tmp:
        create = compile_spawn(os.path.join(tmp, "spawn.so"))
    pid = clone(Args(0, 0, 0, 0, signal.SIGCHLD))
    if pid == 0:
        spawn(41, create)
        os._exit(29)
    assert pid > 0 and os.waitpid(pid, 0) == (pid, 29 << 8)
    assert subprocess.check_output(["/bin/sh", "-c", "echo hi | cat"]) == b"hi\n"
    # Exercise process creation from a thread and syscall restarts
    # caused by SIGCHLD from the other workers' children.
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(lambda n: spawn(n, create), range(64)))
    pid = os.fork()
    if pid == 0:
        program = ("import ctypes as c; lib = c.CDLL(None, use_errno=True); "
                   "assert lib.syscall(435, None, 64) == -1 and c.get_errno() == 14")
        threading.Thread(target=os.execlp, args=("python3", "python3", "-ISB", "-c", program)).start()
        while True:
            signal.pause()
    assert os.waitpid(pid, 0) == (pid, 0)


if __name__ == "__main__":
    validation()
    outputs()
    paired_outputs()
    descendants()
