"""Compare observable OCI and guest behavior using two separately installed CLIs."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

from benchmark import add_filesystem_option, bundle_at, filesystem_flags, install_binary


# Runs under /usr/bin/python3 in each guest. Avoid assertions tied to
# either implementation. Print individual observations for comparison.
PROBE = r'''
import ctypes, errno, fcntl, json, mmap, os, resource, select, socket, struct
seen = {}
def observe(name):
    def call(fn):
        try:
            seen[name] = fn()
        except OSError as e:
            seen[name] = errno.errorcode.get(e.errno, "OS error")
        except Exception as e:
            seen[name] = type(e).__name__
    return call

@observe("AIO read and completion")
def native_aio():
    lib = ctypes.CDLL(None, use_errno=True)
    lib.syscall.restype = ctypes.c_long
    def call(nr, *args):
        result = lib.syscall(nr, *(ctypes.c_ulong(v) for v in args))
        if result < 0:
            raise OSError(ctypes.get_errno(), "native AIO")
        return result
    addr = ctypes.addressof
    ctx = ctypes.c_ulong()
    fd = os.memfd_create("test")
    try:
        os.write(fd, b"abcdef")
        call(206, 2, addr(ctx))
        dest = ctypes.create_string_buffer(4)
        cb = ctypes.create_string_buffer(struct.pack('<QIIHhIQQQQII', 42, 0, 0, 0, 0, fd,
                                                      addr(dest), 4, 1, 0, 0, 0))
        op = ctypes.c_ulong(addr(cb))
        sent = call(209, ctx.value, 1, addr(op))
        ev = (ctypes.c_ulong * 4)()
        wait = (ctypes.c_long * 2)(1, 0)
        n = call(208, ctx.value, 1, 1, addr(ev), addr(wait))
        return sent, n, ev[0], ev[1] == addr(cb), ev[2], ev[3], list(dest.raw)
    finally:
        if ctx.value:
            call(207, ctx.value)
        os.close(fd)

@observe("self pidfd shared offset")
def pidfd_copy():
    proc = os.pidfd_open(os.getpid())
    lib = ctypes.CDLL(None, use_errno=True)
    try:
        with open("/inputs/a", "rb", buffering=0) as f:
            f.seek(65)
            other = lib.syscall(438, proc, f.fileno(), 0)
            if other < 0:
                raise OSError(ctypes.get_errno(), "pidfd_getfd")
            try:
                return os.get_inheritable(other), list(os.read(other, 2)), f.tell()
            finally:
                os.close(other)
    finally:
        os.close(proc)

@observe("namespace descriptor type")
def namespaces():
    result = {}
    for k in ("uts", "mnt", "user", "pid", "net", "ipc"):
        fd = os.open("/proc/self/ns/" + k, os.O_RDONLY)
        try:
            result[k] = fcntl.ioctl(fd, 0xb703)
        finally:
            os.close(fd)
    return result

def syscall_result(nr, *args):
    lib = ctypes.CDLL(None, use_errno=True)
    value = lib.syscall(nr, *(ctypes.c_ulong(x) for x in args))
    if value < 0:
        return errno.errorcode[ctypes.get_errno()]
    return value

@observe("setns without privilege")
def set_namespace():
    fd = os.open("/proc/self/ns/uts", os.O_RDONLY)
    try:
        return [syscall_result(308, fd, flags) for flags in (0, 1 << 26, 1 << 30)] + [
            syscall_result(308, -1, 0), syscall_result(308, 0, 0)]
    finally:
        os.close(fd)

@observe("mount descriptor API without privilege")
def mount_api():
    path = os.open("/tmp", os.O_PATH)
    try:
        return dict(
            fsopen=[syscall_result(430, 0, flags) for flags in (0, 1, 2)],
            fsconfig=[syscall_result(431, fd, 6, 0, 0, 0) for fd in (-1, 0, path)],
            fsmount=[syscall_result(432, -1, f, mask) for f, mask in ((0, 0), (1, 127), (2, 0), (0, 128))],
            move_mount=[syscall_result(429, -1, 0, -1, 0, flags) for flags in (0, 0x77, 8)])
    finally:
        os.close(path)

@observe("UTS")
def uts():
    u = os.uname()
    return u.sysname, u.nodename, u.machine

@observe("PID")
def identity():
    return os.getpid(), os.getppid()

@observe("credentials")
def uid():
    return os.getuid(), os.getgid(), os.geteuid(), os.getegid(), os.getgroups()

@observe("retain credentials")
def same_credentials():
    os.setgid(os.getgid())
    os.setuid(os.getuid())
    os.setresgid(-1, os.getgid(), -1)
    os.setresuid(-1, os.getuid(), -1)
    return os.getresuid(), os.getresgid()

@observe("environment")
def env():
    return os.getcwd(), os.getenv("TEST_VAR"), os.getenv("PATH")

@observe("file limit")
def limit():
    return resource.getrlimit(resource.RLIMIT_NOFILE)

@observe("uname vs proc")
def ver():
    with open("/proc/sys/kernel/osrelease") as file:
        return file.read().strip() == os.uname().release

@observe("proc metadata")
def metadata():
    p = "/proc/version"
    return os.path.isfile(p), os.access(p, os.R_OK), os.access(p, os.X_OK)

@observe("proc sysctl directories")
def sysctl_dirs():
    root = os.open("/proc/sys", os.O_RDONLY | os.O_DIRECTORY)
    try:
        name = "kernel/random"
        sub = os.open(name, os.O_RDONLY | os.O_DIRECTORY, dir_fd=root)
        try:
            return sorted(os.listdir(root)), sorted(os.listdir(sub)), os.path.samestat(
                os.fstat(sub), os.stat(name, dir_fd=root))
        finally:
            os.close(sub)
    finally:
        os.close(root)

@observe("proc sysctl defaults")
def sysctl_defaults():
    values = {}
    for path in ("kernel/randomize_va_space", "vm/mmap_min_addr", "vm/overcommit_memory",
                 "net/core/default_qdisc", "net/core/message_burst", "net/core/message_cost",
                 "net/ipv4/tcp_fastopen_key"):
        with open("/proc/sys/" + path) as f:
            values[path] = f.read(1) == "" if path.endswith("_key") else f.read()
    return values

@observe("loopback view")
def interfaces():
    with open("/proc/net/dev") as file:
        return sorted(row.split(":")[0].strip() for row in file if ":" in row)

@observe("virtual sysfs")
def sysfs():
    with open("/sys/class/net/lo/mtu") as file:
        return int(file.read()) > 0

@observe("per-open UUID")
def uuid():
    def read():
        with open("/proc/sys/kernel/random/uuid") as file:
            return file.read().strip()
    return len(read()), read() != read()

@observe("affinity vs proc")
def cpus():
    with open("/proc/cpuinfo") as file:
        return sum(line.startswith("processor") for line in file) == len(os.sched_getaffinity(0))

@observe("read-only filesystem")
def readonly():
    with open("/forbidden","w") as file:
        file.write("unexpected")
    return "writable"

@observe("hard links")
def aliases():
    stats = [os.stat("/inputs/" + name) for name in ("a", "b", "absolute", "relative")]
    return len({(s.st_dev, s.st_ino) for s in stats}), stats[0].st_nlink

@observe("directory names and inode numbers")
def enumerate_files():
    with os.scandir(b"/inputs") as scan:
        entries = [(e.name, e.inode() == e.stat(follow_symlinks=False).st_ino) for e in scan]
    return len(entries), all(ok for _, ok in entries), len(set(name for name, _ in entries))

@observe("directory relative byte lookup")
def component():
    base = os.open("/inputs", os.O_RDONLY | os.O_DIRECTORY)
    try:
        fd = os.open(b"raw-\xff", os.O_RDONLY, dir_fd=base)
        try:
            return os.read(fd, 16).decode()
        finally:
            os.close(fd)
    finally:
        os.close(base)

@observe("symlink loop")
def loop():
    return os.stat("/inputs/loop").st_size

@observe("independent file offsets")
def offsets():
    with open("/inputs/a", "rb", buffering=0) as a, open("/inputs/b", "rb", buffering=0) as b:
        a.seek(255)
        return list(a.read(3)), list(b.read(3)), list(os.pread(a.fileno(), 3, 131071)), a.tell()

@observe("read-only file private mapping")
def file_map():
    with open("/inputs/a", "rb") as f:
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_COPY) as m:
            m[4095:4099] = b"test"
            return m[4095:4099].decode(), list(os.pread(f.fileno(), 4, 4095))

@observe("file xattr list")
def attributes():
    return sorted(os.listxattr("/inputs/a"))

@observe("tmpfs user xattr")
def tmp_attrs():
    with open("/tmp/attributes", "w") as f:
        os.setxattr(f.fileno(), "user.fixture", b"setting")
        return os.getxattr(f.fileno(), "user.fixture").decode()

@observe("tmpfs")
def tmpfs():
    os.mkdir("/tmp/a")
    with open("/tmp/a/value","w") as file:
        file.write("abc")
    os.symlink("a/value","/tmp/link")
    with open("/tmp/link","r") as file:
        os.unlink("/tmp/a/value")
        return file.read(), os.stat(file.fileno()).st_nlink

@observe("pipe and epoll")
def poll():
    a,b = os.pipe()
    with select.epoll() as ep:
        ep.register(a,select.EPOLLIN)
        os.write(b,b"abc")
        return ep.poll(1)==[(a,select.EPOLLIN)],os.read(a,3).decode()

@observe("named pipe")
def fifo():
    os.mkfifo("/tmp/fifo", 0o600)
    r = os.open("/tmp/fifo", os.O_RDONLY | os.O_NONBLOCK)
    w = os.open("/tmp/fifo", os.O_WRONLY | os.O_NONBLOCK)
    os.write(w, b"fifo")
    return os.read(r, 10).decode()

@observe("regular mknod")
def node():
    os.mknod("/tmp/node", 0o600)
    return os.path.isfile("/tmp/node")

@observe("timerfd query")
def timer():
    c = ctypes.CDLL(None, use_errno=True)
    buf = (ctypes.c_long * 4)(0, 0, 0, 1)
    fd = c.timerfd_create(1, os.O_NONBLOCK)
    if fd < 0 or c.timerfd_gettime(fd, buf):
        raise OSError(ctypes.get_errno(), "timerfd")
    return list(buf)

@observe("robust list")
def robust():
    c = ctypes.CDLL(None, use_errno=True)
    head, size = ctypes.c_void_p(), ctypes.c_size_t()
    if c.syscall(274, 0, ctypes.byref(head), ctypes.byref(size)):
        raise OSError(ctypes.get_errno(), "get_robust_list")
    return bool(head.value), size.value

@observe("personality")
def personality():
    c = ctypes.CDLL(None, use_errno=True)
    return c.personality(0xffffffff), c.personality(0)

@observe("self memory transfers")
def transfers():
    c = ctypes.CDLL(None, use_errno=True)
    src = ctypes.create_string_buffer(b"abcdef")
    dst = ctypes.create_string_buffer(6)
    x = ctypes.addressof(src)
    y = ctypes.addressof(dst)
    a = (ctypes.c_size_t * 4)(x + 3, 3, x, 3)
    b = (ctypes.c_size_t * 2)(y, 6)
    n = c.process_vm_readv(os.getpid(), b, 1, a, 2, 0)
    before = dst.raw.decode()
    m = c.process_vm_writev(os.getpid(), (ctypes.c_size_t * 2)(x, 3), 1, b, 1, 0)
    return n, before, m, dst.raw.decode()

@observe("drop capabilities")
def drop():
    c = ctypes.CDLL(None, use_errno=True)
    header = (ctypes.c_uint * 2)(0x20080522, 0)
    data = (ctypes.c_uint * 6)()
    if c.capset(header, data) or c.capget(header, data):
        raise OSError(ctypes.get_errno(), "capset")
    return list(data)

@observe("copy_file_range offsets")
def copy():
    with open("/tmp/src", "w+b", buffering=0) as src, open("/tmp/dst", "w+b", buffering=0) as dst:
        src.write(b"0123456")
        n = os.copy_file_range(src.fileno(), dst.fileno(), 4, 1, 2)
        return n, src.tell(), dst.tell(), list(dst.read())

@observe("tee")
def tee():
    c = ctypes.CDLL(None, use_errno=True)
    a,b = os.pipe()
    x,y = os.pipe()
    os.write(b,b"test")
    n = c.tee(a, y, ctypes.c_size_t(4), 0)
    if n < 0:
        raise OSError(ctypes.get_errno(), "tee")
    os.close(b)
    os.close(y)
    return n, os.read(a,4).decode(), os.read(x,4).decode()

@observe("splice")
def splice():
    a,b = os.pipe()
    with open("/tmp/stream", "w+b", buffering=0) as f:
        f.write(b"stream")
        n = os.splice(f.fileno(), b, 7, offset_src=1)
        os.close(b)
        return n, f.tell(), os.read(a,7).decode()

@observe("NUMA topology")
def node_topology():
    prefix = "/sys/devices/system/node/"
    def read(name):
        with open(prefix + name) as f:
            return f.read().strip()
    cpus = int(read("node0/cpumap").replace(",", ""), 16)
    return read("online"), read("node0/distance"), cpus.bit_count() == len(os.sched_getaffinity(0))

@observe("NUMA thread policy")
def numa_thread():
    c = ctypes.CDLL(None, use_errno=True)
    mode, mask = ctypes.c_int(-1), ctypes.c_ulong(0)
    word = ctypes.byref(mask)
    if c.syscall(239, None, word, 64, None, 4):
        raise OSError(ctypes.get_errno(), "allowed nodes")
    allowed = mask.value
    if c.syscall(238, 3, word, 64):
        raise OSError(ctypes.get_errno(), "set_mempolicy")
    try:
        if c.syscall(239, ctypes.byref(mode), word, 64, None, 0):
            raise OSError(ctypes.get_errno(), "get_mempolicy")
        return allowed, mode.value, mask.value
    finally:
        c.syscall(238, 0, None, 0)

@observe("NUMA address policy")
def numa_address():
    c = ctypes.CDLL(None, use_errno=True)
    mode, mask = ctypes.c_int(-1), ctypes.c_ulong(1)
    with mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE) as area:
        address = ctypes.c_void_p(ctypes.addressof(ctypes.c_char.from_buffer(area)))
        if c.syscall(237, address, 4096, 2, ctypes.byref(mask), 64, 0):
            raise OSError(ctypes.get_errno(), "mbind")
        try:
            if c.syscall(239, ctypes.byref(mode), ctypes.byref(mask), 64, address, 2):
                raise OSError(ctypes.get_errno(), "get_mempolicy")
            return mode.value, mask.value
        finally:
            c.syscall(237, address, 4096, 0, None, 0, 0)

@observe("session keyring identity")
def session_ring():
    c = ctypes.CDLL(None, use_errno=True)
    def key(op, *args):
        rc = c.syscall(250, op, *args)
        if rc < 0:
            raise OSError(ctypes.get_errno(), "keyctl")
        return rc
    initial = key(0, -3, 0)
    named = key(1, b"fixture")
    desc = ctypes.create_string_buffer(64)
    required = key(6, -3, desc, 64)
    return initial != named, named == key(0, -3, 0), required, desc.value.decode()

@observe("session keyring permissions")
def session_permissions():
    c = ctypes.CDLL(None, use_errno=True)
    named = c.syscall(250, 1, b"again")
    if named < 0 or c.syscall(250, 5, named, 0x3f3f0000):
        raise OSError(ctypes.get_errno(), "keyctl")
    other = c.syscall(250, 1, None)
    return other > 0 and other != named, c.syscall(250, 1, b"again") == named

@observe("private mmap")
def mapped():
    with mmap.mmap(-1,8192,flags=mmap.MAP_PRIVATE) as a:
        a[4094:4098] = b"data"
        return a[4094:4098].decode()

@observe("shared mmap and range writeback")
def sync_region():
    c = ctypes.CDLL(None, use_errno=True)
    with open("/tmp/region", "x+b", buffering=0) as f:
        fd = f.fileno()
        f.truncate(8192)
        f.seek(23)
        with mmap.mmap(fd, 8192, flags=mmap.MAP_SHARED) as view:
            view[4094:4098] = b"data"
            if c.syscall(277, fd, 4094, 4, 7):
                raise OSError(ctypes.get_errno(), "sync_file_range")
            return f.tell(), os.pread(fd, 4, 4094).decode()

@observe("tmpfs syncfs and guest sync")
def sync_mount():
    c = ctypes.CDLL(None, use_errno=True)
    with open("/tmp/writeback", "x+b", buffering=0) as f:
        f.write(b"check")
        if c.syscall(306, f.fileno()) or c.syscall(162):
            raise OSError(ctypes.get_errno(), "syncfs or sync")
        return f.tell(), os.pread(f.fileno(), 5, 0).decode()

@observe("syncfs invalid descriptors")
def sync_errors():
    c = ctypes.CDLL(None, use_errno=True)
    fd = os.open("/tmp", os.O_PATH)
    try:
        return [errno.errorcode.get(ctypes.get_errno()) if c.syscall(306, n) else "accepted"
                for n in (-1, fd)]
    finally:
        os.close(fd)

@observe("memfd seals")
def seal():
    fd=os.memfd_create("file", os.MFD_ALLOW_SEALING)
    os.write(fd,b"xy")
    fcntl.fcntl(fd,fcntl.F_ADD_SEALS,fcntl.F_SEAL_WRITE)
    return fcntl.fcntl(fd,fcntl.F_GET_SEALS),os.pread(fd,2,0).decode()

@observe("datagram socketpair")
def unix():
    a,b=socket.socketpair(type=socket.SOCK_DGRAM)
    a.send(b"local")
    return b.recv(16).decode()

@observe("loopback TCP")
def tcp():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1",0))
        listener.listen(1)
        with socket.create_connection(listener.getsockname(),timeout=1) as peer:
            child,_=listener.accept()
            child.sendall(b"tcp")
            return peer.recv(16).decode()

@observe("socket options")
def socket_options():
    with socket.socket() as stream:
        stream.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        return stream.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE)

@observe("local UDP")
def datagram():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        sock.settimeout(1)
        sock.sendto(b"local", sock.getsockname())
        return sock.recv(16).decode()

@observe("waitpid")
def child():
    pid=os.fork()
    if pid==0: os._exit(17)
    return os.waitstatus_to_exitcode(os.waitpid(pid,0)[1])

@observe("System V message")
def message():
    c=ctypes.CDLL(None,use_errno=True)
    q=c.msgget(0,0o600)
    if q < 0: raise OSError(ctypes.get_errno(),"msgget")
    try:
        sent=c.msgsnd(q,struct.pack("q",3)+b"x",1,2048)
        buf=ctypes.create_string_buffer(16)
        got=c.msgrcv(q,buf,1,3,2048)
        return sent,got,buf.raw[8]
    finally: c.msgctl(q,0,0)

@observe("System V semaphore")
def semaphore():
    c=ctypes.CDLL(None,use_errno=True)
    sem=c.semget(0,1,0o600)
    if sem < 0: raise OSError(ctypes.get_errno(),"semget")
    try:
        setval=c.semctl(sem,0,16,3)
        dec=c.semop(sem,struct.pack("Hhh",0,-1,2048),1)
        return setval,dec,c.semctl(sem,0,12)
    finally: c.semctl(sem,0,0)

@observe("self nice value")
def nice():
    os.setpriority(os.PRIO_PROCESS, 0, 12)
    return os.getpriority(os.PRIO_PROCESS, 0)

@observe("self scheduling policy")
def scheduler():
    os.sched_setscheduler(0, os.SCHED_BATCH, os.sched_param(0))
    return os.sched_getscheduler(0)

@observe("self I/O priority")
def priority():
    c = ctypes.CDLL(None, use_errno=True)
    if c.syscall(251, 1, 0, 0x4007):
        raise OSError(ctypes.get_errno(), "ioprio_set")
    return c.syscall(252, 1, 0)

print(json.dumps(seen))
'''


def fixture(work):
    bundle = work / "bundle"
    bundle.mkdir()
    config = bundle_at(bundle, ["/usr/bin/python3", "-ISB", "-c", PROBE])
    root = bundle / "rootfs"
    install_binary(root, "/usr/bin/python3")
    stdlib = Path(subprocess.check_output(
        ["/usr/bin/python3", "-IS", "-c", "import sysconfig;print(sysconfig.get_path('stdlib'))"],
        text=True).strip())
    # The interpreter's system modules are trusted test input. Do not
    # mount all of /usr or the caller's home in the comparison guests.
    for lib in stdlib.glob("lib-dynload/_ctypes.*.so"):
        install_binary(root, str(lib))
    (root / str(stdlib).lstrip("/")).mkdir(exist_ok=True, parents=True)
    config["mounts"].extend([
        {"destination": "/tmp", "type": "tmpfs", "options": ["mode=1777"]},
        {"destination": str(stdlib), "type": "bind", "source": str(stdlib), "options": ["bind", "ro"]},
    ])
    config["process"]["env"].append("TEST_VAR=guest")
    config["process"]["rlimits"] = [{"type": "RLIMIT_NOFILE", "soft": 512, "hard": 1024}]
    (bundle / "config.json").write_text(json.dumps(config))
    return bundle, config


def run(runtime, work, proxy="default", abi=False):
    bundle, config = fixture(work)
    inputs = bundle / "rootfs" / "inputs"
    inputs.mkdir()
    (inputs / "a").write_bytes(bytes(range(256)) * 513)
    os.link(inputs / "a", inputs / "b")
    (inputs / "absolute").symlink_to("/inputs/a")
    (inputs / "relative").symlink_to("a")
    (inputs / "loop").symlink_to("loop")
    (inputs / os.fsdecode(b"raw-\xff")).write_bytes(b"value")
    for i in range(300):
        (inputs / f"fixture-{i}").touch()
    state = work / "state"
    state.mkdir(mode=0o700)
    base = [runtime, *filesystem_flags(proxy), "--rootless", "--network=none", "--ignore-cgroups", f"--root={state}"]

    def cli(*args, detached=False, check=True):
        result = subprocess.run(base + list(args), timeout=15, text=True,
                                stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL if detached else subprocess.PIPE,
                                stderr=None if detached else subprocess.PIPE)
        if check and result.returncode:
            raise RuntimeError((args, result.returncode, result.stdout, result.stderr))
        return result

    seen = json.loads(cli("run", "--bundle", str(bundle), "probe").stdout)
    if abi:
        for suite in ("descriptors", "keyrings", "numa", "schedule", "aio", "landlock", "uring"):
            source = Path(__file__).with_name(suite + ".py").read_text()
            config["process"]["args"] = ["/usr/bin/python3", "-ISB", "-c", source]
            (bundle / "config.json").write_text(json.dumps(config))
            flags = {"landlock": ["--landlock=enabled"], "uring": ["--iouring"]}.get(suite, [])
            cli(*flags, "run", "--bundle", str(bundle), "abi-" + suite)
            print(f"{runtime} {suite} guest checks passed", flush=True)
    config["process"]["args"] = ["/bin/sleep", "30"]
    (bundle / "config.json").write_text(json.dumps(config))
    try:
        # The reference CLI does not support standalone rootless create.
        cli("run", "--detach", "--bundle", str(bundle), "demo", detached=True)
        seen["run --detach"] = json.loads(cli("state", "demo").stdout)["status"]
        seen["list"] = cli("list", "--quiet").stdout.splitlines()
        seen["exec"] = cli("exec", "--env=HELLO=world", "--cwd=/tmp", "demo",
                           "/bin/sh", "-c", 'echo "$HELLO $PWD"').stdout.strip()
        seen["exit status"] = cli("exec", "demo", "/bin/sh", "-c", "exit 23", check=False).returncode
        cli("pause", "demo")
        seen["pause"] = json.loads(cli("state", "demo").stdout)["status"]
        cli("resume", "demo")
        seen["resume"] = json.loads(cli("state", "demo").stdout)["status"]
        with subprocess.Popen(base + ["wait", "demo"], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True) as waiter:
            try:
                time.sleep(.15)
                cli("kill", "demo", "TERM")
                output, error = waiter.communicate(timeout=5)
                if waiter.returncode:
                    raise RuntimeError(("wait", waiter.returncode, error))
                seen["wait"] = json.loads(output)
            finally:
                if waiter.poll() is None:
                    waiter.kill()
        # State cleanup can finish asynchronously after a wait.
        for _ in range(100):
            if json.loads(cli("state", "demo").stdout)["status"] == "stopped":
                break
            time.sleep(.01)
        cli("delete", "demo")
        seen["delete"] = cli("list", "--quiet").stdout.splitlines()
    finally:
        cli("delete", "--force", "demo", check=False)
    return seen


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", default="./runb")
    parser.add_argument("--runsc", default="runsc")
    parser.add_argument("--strict", action="store_true", help="fail on any difference")
    parser.add_argument("--abi", action="store_true", help="also run the standalone ABI suites in both guests")
    add_filesystem_option(parser)
    args = parser.parse_args()
    results = []
    for program in (args.runtime, args.runsc):
        print(subprocess.check_output([program, "--version"], text=True).splitlines()[0], flush=True)
        with tempfile.TemporaryDirectory(prefix="rb-compare-") as tmp:
            results.append(run(program, Path(tmp), args.proxy, args.abi))
    left, right = results
    common = 0
    for name in sorted(left.keys() | right.keys()):
        if name in left and name in right and left[name] == right[name]:
            common += 1
            print("match", name, left[name])
        else:
            print("DIFFERENCE", name, left.get(name), "vs", right.get(name))
    print(f"{common}/{len(left.keys() | right.keys())} observations agree")
    if args.strict and left != right:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
