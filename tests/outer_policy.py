"""Run one fixture under a more restrictive outer syscall policy."""
import ctypes
import os
import struct
import sys


def restrict():
    number, field, op = {
        "compare-files": (312, 32, 0),  # kcmp(KCMP_FILE)
        "tun": (16, 24, 0x400454CA),  # ioctl(TUNSETIFF)
        "signal-mask": (101, 16, 0x420A),  # ptrace(PTRACE_GETSIGMASK)
        "signal-change": (101, 16, 0x420B),  # ptrace(PTRACE_SETSIGMASK)
        "syscall-info": (101, 16, 0x420E),  # ptrace(PTRACE_GET_SYSCALL_INFO)
    }[sys.argv[1]]
    libc = ctypes.CDLL(None, use_errno=True)
    checks = (
        (0x20, 0, 0, 0),                 # syscall
        (0x15, 0, 3, number),
        (0x20, 0, 0, field),
        (0x15, 0, 1, op),
        (6, 0, 0, 0x50001),              # EPERM
        (6, 0, 0, 0x7FFF0000),
    )
    code = b"".join(struct.pack("HBBI", *row) for row in checks)
    program = (ctypes.c_ulong * 2)(len(checks), ctypes.cast(ctypes.c_char_p(code), ctypes.c_void_p).value)
    assert libc.prctl(38, 1, 0, 0, 0) == 0
    assert libc.prctl(22, 2, program, 0, 0) == 0
    os.execv(sys.argv[2], sys.argv[2:])


if __name__ == "__main__":
    restrict()
