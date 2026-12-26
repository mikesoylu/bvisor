"""Compare System V IPC operation results and errno against Linux or runsc."""

import argparse

from compare_ipc import linux_probe, probe


def observe_operations(ipc_only=True):
    import ctypes as c
    import errno
    import json
    import os
    import struct

    assert ipc_only
    lib = c.CDLL(None, use_errno=True)
    lib.msgrcv.argtypes = (c.c_int, c.c_void_p, c.c_size_t, c.c_long, c.c_int)
    results = {}

    def record(name, rc):
        results[name] = rc if rc >= 0 else errno.errorcode[c.get_errno()]

    # An unshared Linux guest starts with capabilities in its new user
    # namespace. Remove them for the mode checks, including CAP_IPC_OWNER.
    assert lib.syscall(126, (c.c_uint32 * 2)(0x20080522, 0), (c.c_uint32 * 6)()) == 0
    key = 12193822
    out = c.create_string_buffer(128)
    modes = (0o001, 0o100, 0o040, 0o004, 0o200, 0o777)
    nowait, noerror, exclude, copy = 2048, 4096, 8192, 16384
    remove, update, stat = 0, 1, 2
    queue = lib.msgget(key, 0o3600)
    assert queue >= 0
    packet = struct.pack("=q", 5) + b"hello"
    try:
        for mode in modes:
            rc = lib.msgget(key, mode)
            record(f"msgget mode {mode:o}", 0 if rc == queue else rc)
        for selector in (0, 1, 3, 5, 7, 10, -1, -3, -5, -6, -(2**63)):
            assert lib.msgsnd(queue, packet, 5, nowait) == 0
            for flags in (exclude, copy, exclude | noerror, copy | noerror):
                rc = lib.msgrcv(queue, out, 4, selector, flags | nowait)
                record(f"msgrcv short flags {flags} selector {selector}", rc)
                if rc >= 0:
                    assert lib.msgsnd(queue, packet, 5, nowait) == 0
            assert lib.msgrcv(queue, out, 32, 0, nowait) == 5
        assert lib.msgsnd(queue, packet, 5, nowait) == 0
        for flags, name in ((copy, "MSG_COPY"), (0, "msgrcv")):
            record(f"{name} null buffer", lib.msgrcv(queue, None, 16, 0, flags | nowait))
            assert lib.msgctl(queue, stat, out) == 0
            record(f"length after {name}", struct.unpack_from("=Q", out, 80)[0])
        results["receiver after msgrcv"] = struct.unpack_from("=I", out, 100)[0] == os.getpid()
        lib.msgrcv(queue, out, 16, 0, nowait)
        for limit in range(4):
            assert lib.msgctl(queue, stat, out) == 0
            struct.pack_into("=Q", out, 88, limit)
            record(f"msgctl limit {limit}", lib.msgctl(queue, update, out))
            for i in range(4):
                record(f"zero send {i} limit {limit}", lib.msgsnd(queue, packet, 0, nowait))
            for i in range(4):
                record(f"zero receive {i} limit {limit}", lib.msgrcv(queue, out, 0, 0, nowait))
        for command in (stat, 11, 13, update, 3, 12):
            record(f"msgctl null {command}", lib.msgctl(queue, command, None))
        for command in (stat, 3, 11, 12, 13):
            record(f"msgctl IPC_64 {command}", lib.syscall(71, queue, 256 | command, out))
    finally:
        assert lib.msgctl(queue, remove, None) == 0

    sem = lib.semget(key, 2, 0o3600)
    assert sem >= 0
    try:
        for mode in modes:
            for count in (0, 2, 3):
                rc = lib.semget(key, count, mode)
                record(f"semget count {count} mode {mode:o}", 0 if rc == sem else rc)
        for command in (update, stat, 3, 13, 17, 18, 19, 20):
            record(f"semctl null {command}", lib.semctl(sem, 0, command, None))
        for command in (stat, 3, 11, 12, 13, 14, 15, 18, 19, 20):
            record(f"semctl IPC_64 {command}", lib.syscall(66, sem, 0, 256 | command, out))
        for num in (0, 2, 3, -1):
            for command in (11, 12, 14, 15, 16):
                rc = lib.semctl(sem, num, command, 0)
                if command == 11 and rc > 0:  # GETPID varies with the PID namespace.
                    rc = 1
                record(f"semctl {command} index {num}", rc)
        for value in (-1, 0, 32768, 32767):
            record(f"SETVAL {value}", lib.semctl(sem, 0, 16, value))
        for num, delta in ((0, 1), (0, -32768), (1, -1), (1, 0), (2, 0)):
            op = struct.pack("=HhH", num, delta, nowait)
            record(f"semop {num} {delta}", lib.semop(sem, op, 1))
        for sec, ns in ((-1, 0), (0, 1000000000), (0, 0)):
            op = struct.pack("=HhH", 1, -1, 0)
            result = lib.semtimedop(sem, op, 1, struct.pack("=qq", sec, ns))
            record(f"semtimedop {sec} {ns}", result)
    finally:
        assert lib.semctl(sem, 0, remove) == 0

    segment = lib.shmget(key, 31, 0o3600)
    assert segment >= 0
    try:
        for mode in modes:
            for size in (0, 20, 31, 32):
                rc = lib.shmget(key, size, mode)
                record(f"shmget size {size} mode {mode:o}", 0 if rc == segment else rc)
        for command in (update, stat, 3, 13, 14, 15):
            record(f"shmctl null {command}", lib.shmctl(segment, command, None))
        for command in (stat, 3, 13, 14, 15):
            record(f"shmctl IPC_64 {command}", lib.syscall(31, segment, 256 | command, out))
    finally:
        assert lib.shmctl(segment, remove, None) == 0

    print(json.dumps(results, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", default="./runb")
    parser.add_argument("--runsc", help="compare to this runsc binary instead of a private Linux namespace")
    parser.add_argument("--platform", choices=["systrap", "ptrace", "notify"])
    parser.add_argument("--nonroot", action="store_true", help="use UID 123 and GID 456")
    parser.add_argument("--strict", action="store_true", help="fail if any result differs")
    args = parser.parse_args()
    options = dict(nofile=1024, nonroot=args.nonroot, observer=observe_operations)
    left = probe(args.runtime, args.platform, ipc_only=True, **options)
    if args.runsc:
        right = probe(args.runsc, None, ipc_only=True, **options)
    else:
        right = linux_probe(**options)
    if len(left) != 205 or left.keys() != right.keys():
        raise SystemExit("incomplete SysV comparison")
    differences = [key for key in left if left[key] != right[key]]
    for key in differences:
        print("DIFFERENCE", key, left[key], "vs", right[key])
    print(f"{len(left) - len(differences)}/{len(left)} matching observations")
    if args.strict and differences:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
