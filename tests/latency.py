"""Measure warm operations from inside matching Python guests, excluding startup."""
import argparse
import json
from pathlib import Path
import statistics
import subprocess
import tempfile

from compare import fixture
from benchmark import add_filesystem_option, erofs_root, filesystem_flags


GUEST = r'''
import json, os, socket, time

samples = {}

def measure(name, iterations, operation):
    for _ in range(20):
        operation()
    start = time.perf_counter_ns()
    for _ in range(iterations):
        operation()
    samples[name] = (time.perf_counter_ns() - start) / (1000 * iterations)

def read_file():
    fd = os.open("/marker", os.O_RDONLY)
    assert os.read(fd, 16) == b"ready"
    os.close(fd)

def read_version():
    fd = os.open("/proc/version", os.O_RDONLY)
    assert os.read(fd, 128).startswith(b"Linux")
    os.close(fd)

def create_socket():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.close()

def uname():
    assert os.uname().sysname == "Linux"

def fork_wait():
    pid = os.fork()
    if pid == 0:
        os._exit(0)
    assert os.waitpid(pid, 0) == (pid, 0)

reader, writer = os.pipe()
block = b"x" * 4096

def pipe_copy():
    assert os.write(writer, block) == 4096
    assert os.read(reader, 4096) == block

measure("getpid", 50000, os.getpid)
measure("uname", 3000, uname)
measure("pipe_4KiB", 4000, pipe_copy)
measure("tcp_socket", 1500, create_socket)
measure("file", 1500, read_file)
measure("proc_version", 1000, read_version)
measure("fork_wait", 50, fork_wait)

# Keep both ends on the same private tmpfs, with preallocated content.
# Explicit positions make all iterations copy the same extent.
with open("/tmp/source", "w+b", buffering=0) as src, open("/tmp/dest", "w+b", buffering=0) as dst:
    data = bytes(range(256)) * 4096
    src.write(data)
    dst.write(bytes(len(data)))
    a, b = src.fileno(), dst.fileno()

    def copy_extent():
        offset = 0
        while offset < len(data):
            n = os.copy_file_range(a, b, len(data) - offset, offset, offset)
            assert n > 0
            offset += n

    def splice_pipe():
        assert os.splice(a, writer, 4096, offset_src=0) == 4096
        assert os.splice(reader, b, 4096, offset_dst=0) == 4096

    measure("copy_1MiB", 96, copy_extent)
    assert os.pread(b, len(data), 0) == data
    os.pwrite(b, bytes(4096), 0)
    measure("splice_4KiB", 2000, splice_pipe)
    assert os.pread(b, len(data), 0) == data
print(json.dumps(samples))
'''


FILE_IO = r'''
import json, os, time

samples = {}
n = 1024
file = os.open("/tmp/data", os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
alias = os.dup2(file, 520)
assert os.write(file, b"x" * (4096 * n)) == 4096 * n

def measure(name, operation, size, sequential):
    # Seek outside the timed interval, then check the shared position.
    os.lseek(file, 0, os.SEEK_SET)
    for _ in range(16):
        operation()
    os.lseek(file, 0, os.SEEK_SET)
    start = time.perf_counter_ns()
    for _ in range(n):
        operation()
    samples[name] = (time.perf_counter_ns() - start) / (1000 * n)
    assert os.lseek(alias, 0, os.SEEK_CUR) == (size * n if sequential else 0)

for size in (128, 4096):
    data = b"x" * size
    parts = [bytearray(size // 2), bytearray(size // 2)]
    wide = [bytearray(size // 32) for _ in range(32)]
    for label, fd in (("low", file), ("high", alias)):
        def read():
            assert os.read(fd, size) == data

        def write():
            assert os.write(fd, data) == size

        def positioned():
            assert os.pread(fd, size, 0) == data

        def vector():
            assert os.readv(fd, parts) == size

        def scatter():
            assert os.readv(fd, wide) == size

        def gather():
            assert os.writev(fd, wide) == size

        for op in (read, write, positioned, vector, scatter, gather):
            measure(f"{label}_{op.__name__}_{size}", op, size, op != positioned)
        assert b"".join(parts) == b"".join(wide) == data
os.close(alias)
os.close(file)
print(json.dumps(samples))
'''


MAPPINGS = r'''
import ctypes as c, json, time

lib = c.CDLL(None, use_errno=True)
lib.mmap.restype = c.c_void_p
lib.mremap.restype = c.c_void_p
base = lib.mmap(None, 4096, 3, 0x22, -1, 0)
assert base != c.c_void_p(-1).value
addr = c.c_void_p(base)
samples = {}


def allocate():
    p = lib.mmap(None, 4096, 3, 0x22, -1, 0)
    assert p != c.c_void_p(-1).value
    assert lib.munmap(c.c_void_p(p), 4096) == 0


def replace():
    assert lib.mmap(addr, 4096, 3, 0x32, -1, 0) == base


def resize():
    assert lib.mremap(addr, 4096, 4096, 0) == base


def protect():
    assert lib.mprotect(addr, 4096, 1) == 0
    assert lib.mprotect(addr, 4096, 3) == 0


for name, op in (("mmap_munmap", allocate), ("map_fixed", replace), ("mremap_same", resize), ("mprotect_pair", protect)):
    for _ in range(100):
        op()
    start = time.monotonic_ns()
    for _ in range(5000):
        op()
    samples[name] = (time.monotonic_ns() - start) / 5_000_000
assert lib.munmap(addr, 4096) == 0
print(json.dumps(samples))
'''


IDENTITIES = r'''
import ctypes, json, os, time

samples = {}
lib = ctypes.CDLL(None, use_errno=True)
lib.syscall.restype = ctypes.c_long
uid, gid = os.getuid(), os.getgid()
for name, nr, args, expected in [
    ("getuid", 102, (), uid),
    ("getegid", 108, (), gid),
    ("setuid", 105, (uid,), 0),
    ("setregid", 114, (-1, gid), 0),
    ("setresuid", 117, (uid, -1, uid), 0),
]:
    invoke = lib.syscall
    for _ in range(32):
        assert invoke(nr, *args) == expected, (name, ctypes.get_errno())
    start = time.perf_counter_ns()
    for _ in range(3000):
        assert invoke(nr, *args) == expected, (name, ctypes.get_errno())
    samples[name] = (time.perf_counter_ns() - start) / 3000000
assert os.getuid() == uid and os.getgid() == gid
print(json.dumps(samples))
'''


RING = r'''
import json

samples = {}
fd = os.memfd_create("source")
os.write(fd, b"abcdefgh")
dest = c.create_string_buffer(8)
vec = (word * 2)(addr(dest), 8)
payload = bytes(range(256))
os.write(fd, payload)
scatter = c.create_string_buffer(256)
tables = (word * (4 * 32))()
for i in range(32):
    tables[i*4:i*4+4] = addr(scatter) + i*8 + 4, 4, addr(scatter) + i*8, 4
for op, name in [(0, "nop"), (1, "readv"), (1, "readv_split")]:
    for count in (1, 8, 32):
        ring = Ring(count)
        # Give each runtime the same request. Use its advertised feature
        # bit to choose the descriptor or registered-index enter ABI.
        index = ring.fd
        flags = 1
        if prefer_indices and ring.features & 8192:
            request = (word * 2)(0xffffffff, ring.fd)
            assert syscall(427, ring.fd, 20, addr(request), 1) == 1
            index, flags = request[0], 17
        c.memset(addr(scatter), 0, len(scatter))
        for i in range(count):
            if name == "readv_split":
                ring.push(op, i, fd, 8 + i*8, addr(tables) + i*32, 2)
            elif op:
                ring.push(op, i, fd, 0, addr(vec), 1)
            else:
                ring.push(op, i)
        loops = 1024
        for n in range(loops + 32):
            if n == 32:
                start = time.perf_counter_ns()
            # Reuse immutable, densely packed entries on every wrap.
            ring.put(ring.sq[1], (n + 1) * count)
            assert syscall(426, index, count, count, flags, 0, 8) == count
            assert ring.read(ring.cq[1]) == (n + 1) * count
            if n < 32 or n + 1 == loops + 32:
                for tag in range(count):
                    assert ring.pop() == (tag, 8 if op else 0, 0)
            else:
                ring.put(ring.cq[0], (n + 1) * count)
        samples[f"{name}_x{count}"] = (time.perf_counter_ns() - start) / (loops * count * 1000)
        if name == "readv_split":
            expected = b''.join(payload[i+4:i+8] + payload[i:i+4] for i in range(0, count*8, 8))
            assert scatter.raw == expected.ljust(256, b'\x00')
        elif op:
            assert dest.raw == b"abcdefgh"
        assert ring.read(ring.cq[4]) == 0 and ring.read(ring.sq[5]) == 0
        if flags == 17:
            request[1] = 0
            assert syscall(427, ring.fd, 21, addr(request), 1) == 1
        ring.close()
os.close(fd)
print(json.dumps(samples))
'''

PATHS = r'''
import json, os, time

samples = {}
root = os.open("/", os.O_DIRECTORY)

def read(path, base):
    fd = os.open(path, os.O_RDONLY, dir_fd=base)
    assert os.read(fd, 16) == b"ready"
    os.close(fd)

def stat(path, base):
    assert os.stat(path, dir_fd=base).st_size == 5

for operation in (read, stat):
    for mode, path, base in (("absolute", "/marker.txt", None),
                             ("cwd", "marker.txt", None), ("dirfd", "marker.txt", root)):
        for _ in range(20):
            operation(path, base)
        start = time.perf_counter_ns()
        for _ in range(3000):
            operation(path, base)
        samples[operation.__name__ + "_" + mode] = (time.perf_counter_ns() - start) / 3000000
os.close(root)
print(json.dumps(samples))
'''

ROTATION = r'''
import json, os, time

samples = {}
for width in (1, 2, 32, 128):
    paths = [f"/read-{i}.txt" for i in range(width)]
    for i in range(4096 + 256):
        if i == 256:
            start = time.perf_counter_ns()
        fd = os.open(paths[i % width], os.O_RDONLY)
        assert os.read(fd, 8) == b"ready"
        os.close(fd)
    samples[f"read_{width}_files"] = (time.perf_counter_ns() - start) / 4096000
print(json.dumps(samples))
'''

PROC = r'''
import json, os, stat, time

samples = {}

def read(path):
    fd = os.open(path, os.O_RDONLY)
    assert os.read(fd, 512)
    os.close(fd)

def metadata(path):
    assert stat.S_ISREG(os.stat(path).st_mode)

def readable(path):
    assert os.access(path, os.R_OK)

for operation in (read, metadata, readable):
    for label, path in (("version", "/proc/version"), ("hostname", "/proc/sys/kernel/hostname"),
                        ("boot_id", "/proc/sys/kernel/random/boot_id")):
        for _ in range(20):
            operation(path)
        start = time.perf_counter_ns()
        for _ in range(2000):
            operation(path)
        samples[operation.__name__ + "_" + label] = (time.perf_counter_ns() - start) / 2000000
print(json.dumps(samples))
'''

SCAN = r'''
import json, os, time

samples = {}
for name in ("first_scan", "repeat_scan"):
    start = time.perf_counter_ns()
    with os.scandir("/scan") as entries:
        if names_only:
            files = [entry.name for entry in entries]
        else:
            files = {entry.name: entry.stat().st_size for entry in entries}
    samples[name] = (time.perf_counter_ns() - start) / 1000
    expected = {f"file{i:05}": i % 16 for i in range(1536)}
    assert sorted(files) == list(expected) if names_only else files == expected
print(json.dumps(samples))
'''


UTS = r"""
import ctypes, json, mmap, time

lib = ctypes.CDLL(None)
region = mmap.mmap(-1, 2*mmap.PAGESIZE, flags=mmap.MAP_PRIVATE)
base = ctypes.addressof(ctypes.c_char.from_buffer(region))
samples = {}
for name, pos in (("uname_aligned", 0), ("uname_cross", mmap.PAGESIZE-128)):
    buf = ctypes.c_void_p(base + pos)
    for _ in range(100):
        assert lib.uname(buf) == 0
    start = time.perf_counter_ns()
    for _ in range(5000):
        assert lib.uname(buf) == 0
    samples[name] = (time.perf_counter_ns()-start) / 5_000_000
    assert region[pos:pos+6] == b"Linux\0"
    assert region[pos+130] and region[pos+260:pos+267] == b"x86_64\0"
print(json.dumps(samples))
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", default="./runb")
    parser.add_argument("--runsc", default="runsc")
    parser.add_argument("--dcache", type=int, help="set the name retention limit for --runtime only")
    platforms = parser.add_mutually_exclusive_group()
    platforms.add_argument("--ptrace", action="store_true", help="select --platform=ptrace for both runtimes")
    platforms.add_argument("--systrap", action="store_true", help="select --platform=systrap for both runtimes")
    parser.add_argument("--slow-traps", action="store_true",
                        help="select --systrap-disable-fast-path for both runtimes")
    parser.add_argument("--ring-indices", action="store_true",
                        help="use io_uring ring indices when REG_REG_RING is advertised")
    parser.add_argument("--runs", type=int, default=9)
    parser.add_argument("--erofs", action="store_true", help="use a read-only EROFS root and the same stdlib bind")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--file-io", action="store_true", help="time reads and writes via two aliases of the same tmpfs file")
    modes.add_argument("--mappings", action="store_true", help="time mapping reuse, replacement, remapping and protection")
    modes.add_argument("--multishot", action="store_true", help="time io_uring READ_MULTISHOT from a prefilled pipe")
    modes.add_argument("--tcp", action="store_true", help="time io_uring TCP RECV and two-vector RECVMSG")
    modes.add_argument("--udp", action="store_true", help="time io_uring UDP RECV, RECVMSG and multishot RECVMSG")
    modes.add_argument("--iouring", action="store_true", help="time io_uring NOP and eight-byte READV with one or two destinations")
    modes.add_argument("--scan", action="store_true",
                       help="measure first and second directory traversal with stat on 1,536 files")
    modes.add_argument("--list-only", action="store_true",
                       help="traverse the same directory without per-file stat calls")
    modes.add_argument("--paths", action="store_true",
                       help="measure repeated reads and stat using absolute, cwd and directory-relative paths")
    modes.add_argument("--rotate", action="store_true",
                       help="measure absolute opens, reads and closes cycling over 1, 2, 32 and 128 files")
    modes.add_argument("--proc", action="store_true",
                       help="measure reads, stat and access on three static procfs files")
    modes.add_argument("--uname", action="store_true",
                       help="time uname on a page boundary and across two writable pages")
    modes.add_argument("--identities", action="store_true", help="measure scalar credential calls")
    add_filesystem_option(parser)
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("runs must be positive")
    if args.ring_indices and not args.iouring:
        parser.error("--ring-indices requires --iouring")
    if args.slow_traps and not args.systrap:
        parser.error("--slow-traps requires --systrap")
    with tempfile.TemporaryDirectory(prefix="rb-latency-") as tmp:
        work = Path(tmp)
        bundle, config = fixture(work)
        scanning = args.scan or args.list_only
        config["process"]["args"][-1] = f"names_only = {args.list_only}\n" + SCAN if scanning else GUEST
        if args.file_io:
            config["process"]["rlimits"] = [{"type": "RLIMIT_NOFILE", "soft": 1024, "hard": 1024}]
            config["process"]["args"][-1] = FILE_IO
        if args.proc:
            config["process"]["args"][-1] = PROC
        if args.uname:
            config["process"]["args"][-1] = UTS
        if args.mappings:
            config["process"]["args"][-1] = MAPPINGS
        if args.identities:
            config["process"]["args"][-1] = IDENTITIES
        if args.paths:
            config["process"]["args"][-1] = PATHS
            (bundle / "rootfs" / "marker.txt").write_bytes(b"ready")
        if args.rotate:
            config["process"]["args"][-1] = ROTATION
            for i in range(128):
                (bundle / "rootfs" / f"read-{i}.txt").write_bytes(b"ready")
        queues = args.iouring or args.udp or args.tcp or args.multishot
        if queues:
            code = Path(__file__).with_name("uring.py").read_text().split("def register_rules(")[0]
            transport = "read" if args.multishot else "udp" if args.udp else "tcp"
            probe = RING if args.iouring else Path(__file__).with_name(f"ring_{transport}_benchmark.py").read_text()
            config["process"]["args"][-1] = code + f"\nprefer_indices = {args.ring_indices}\n" + probe
        if scanning:
            folder = bundle / "rootfs" / "scan"
            folder.mkdir()
            for i in range(1536):
                (folder / f"file{i:05}").write_bytes(bytes(i % 16))
        (bundle / "rootfs" / "marker").write_bytes(b"ready")
        if args.erofs:
            erofs_root(bundle, config)
        (bundle / "config.json").write_text(json.dumps(config))
        commands = []
        for i, exe in enumerate((args.runtime, args.runsc)):
            print(subprocess.check_output([exe, "--version"], text=True).splitlines()[0])
            state = work / f"state-{i}"
            state.mkdir(mode=0o700)
            platform = ["--platform=ptrace"] if args.ptrace else []
            if args.systrap:
                platform = ["--platform=systrap"]
                if args.slow_traps:
                    platform.append("--systrap-disable-fast-path")
            names = [f"--dcache={args.dcache}"] if i == 0 and args.dcache is not None else []
            commands.append([exe, *platform, *names, *filesystem_flags(args.proxy), "--rootless", "--network=none", "--ignore-cgroups",
                             f"--root={state}", *(["--iouring"] if queues else []),
                             "run", "--bundle", str(bundle), "measure"])
        results = [[], []]
        unsupported = False
        for round_id in range(args.runs):
            for i in (round_id % 2, 1 - round_id % 2):
                if i == 1 and unsupported:
                    continue
                result = subprocess.check_output(commands[i], stdin=subprocess.DEVNULL, timeout=45)
                sample = json.loads(result)
                if (args.udp or args.tcp or args.multishot) and "error" in sample:
                    if i != 1 or round_id:
                        raise RuntimeError(sample["error"])
                    print("Comparison unavailable,", sample["error"])
                    unsupported = True
                    continue
                results[i].append(sample)
        unit = "read" if args.multishot else "packet" if args.udp else "receive" if args.tcp else "iteration"
        labels = "bvisor" if unsupported else "runtime / reference"
        print(f"Median microseconds per {unit}, {args.runs} runs, {labels}")
        for name in results[0][0]:
            medians = [statistics.median(row[name] for row in runs) for runs in results if runs]
            print(f"{name:15}", " ".join(f"{value:10.3f}" for value in medians))


if __name__ == "__main__":
    main()
