"""Independent, dependency-free client for the containerd task socket."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import select
import signal
import socket
import struct
import subprocess
import time


def varint(num):
    parts = bytearray()
    while num >= 128:
        parts.append(128 | num & 127)
        num >>= 7
    parts.append(num)
    return bytes(parts)


def field(n, value):
    if isinstance(value, int):
        return varint(n << 3) + varint(value)
    if not isinstance(value, bytes):
        value = str(value).encode()
    return varint(n << 3 | 2) + varint(len(value)) + value


def parse(data):
    it = iter(data)

    def integer(first):
        value = first & 127
        shift = 7
        while first >= 128:
            first = next(it)
            value |= (first & 127) << shift
            shift += 7
        return value

    for byte in it:
        tag = integer(byte)
        if tag & 7 == 1:
            yield tag >> 3, struct.unpack("<d", bytes(next(it) for _ in range(8)))[0]
            continue
        assert tag & 7 in (0, 2)
        n = integer(next(it))
        yield tag >> 3, n if not tag & 7 else bytes(next(it) for _ in range(n))


def message(data):
    return dict(parse(data))


class Client:
    def __init__(self, path, task="smoke"):
        self.task = task
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(8)
        self.sock.connect(path)
        self.stream = -1

    def send(self, method, body=b"", *, task=None, version=3, deadline=0):
        self.stream += 2
        if task is None:
            task = self.task
        rpc = (field(1, f"containerd.task.v{version}.Task") + field(2, method) +
               field(3, field(1, task) + body) + field(4, deadline))
        self.sock.sendall(struct.pack("!IIBB", len(rpc), self.stream, 1, 0) + rpc)
        return self.stream

    def read(self, n):
        raw = bytearray()
        while len(raw) < n:
            chunk = self.sock.recv(n - len(raw))
            assert chunk, "early EOF"
            raw.extend(chunk)
        return raw

    def receive(self, stream, code=0, *, repeated=False):
        n, serial, kind, flags = struct.unpack("!IIBB", self.read(10))
        assert (serial, kind, flags) == (stream, 2, 0), (serial, stream, kind, flags)
        reply = message(self.read(n))
        status = message(reply.get(1, b""))
        assert status.get(1, 0) == code, (status, code)
        payload = reply.get(2, b"")
        return list(parse(payload)) if repeated else message(payload)

    def call(self, method, body=b"", *, code=0, **kwargs):
        return self.receive(self.send(method, body, **kwargs), code)


def gone(fd):
    assert select.select([fd], [], [], 5)[0], "process did not terminate"


@contextmanager
def service(case, proxy, version=3, *, cgroup="", systemd=False, task="smoke", tenant="test", sandboxes=False,
            network="none", netlink="none", overlay="", shared_root=""):
    env = dict(os.environ, XDG_RUNTIME_DIR=str(case.dir), MAX_SHIM_VERSION=str(version),
               BVISOR_SHIM_PROXY=proxy)
    env.pop("BVISOR_SHIM_PLATFORM", None)
    if os.environ.get("RB_PLATFORM"):
        env["BVISOR_SHIM_PLATFORM"] = os.environ["RB_PLATFORM"]
    for key in ["TTRPC_ADDRESS", "BVISOR_SHIM_CGROUP_ROOT"]:
        env.pop(key, None)
    env["BVISOR_SHIM_CGROUP_ROOT"] = cgroup
    env["BVISOR_SHIM_SHARED_ROOT"] = str(shared_root)
    env["BVISOR_SHIM_SYSTEMD_CGROUP"] = "true" if systemd else "false"
    env["BVISOR_SHIM_SANDBOXES"] = "true" if sandboxes else "false"
    env["BVISOR_SHIM_NETWORK"] = network
    env["BVISOR_SHIM_CNI_FORWARD"] = ""
    env["BVISOR_SHIM_CNI_INGRESS"] = ""
    env["BVISOR_SHIM_CNI_INGRESS6"] = ""
    env["BVISOR_SHIM_CNI_SERVICES"] = ""
    env["BVISOR_SHIM_CNI_DNS"] = ""
    env["BVISOR_SHIM_OVERLAY"] = overlay
    env["BVISOR_SHIM_NETLINK"] = netlink
    command = [case.cmd[0], "shim", "-id", task, "-namespace", tenant, "-bundle", case.bundle]

    def invoke(action, *, namespace=tenant, ok=True):
        args = list(command)
        args[5] = namespace
        p = subprocess.run([*args, action], env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
        assert bool(p.returncode) != ok, (args, p.returncode, p.stdout, p.stderr)
        return p.stdout

    started = json.loads(invoke("start"))
    assert started["protocol"] == "ttrpc" and started["version"] == version
    path = started["address"].removeprefix("unix://")
    assert (case.bundle / "address").read_text() == started["address"]
    client = Client(path, task)
    pid = int((case.bundle / "shim.pid").read_text())
    assert client.call("Connect", version=2)[1] == pid
    handle = os.pidfd_open(pid)
    try:
        yield client, path, handle, invoke
    finally:
        client.sock.close()
        if not select.select([handle], [], [], 0.2)[0]:
            signal.pidfd_send_signal(handle, signal.SIGKILL)
        gone(handle)
        os.close(handle)
        if (case.bundle / ".bvisor").exists():
            invoke("delete")
        for name in [".bvisor", "shim.pid", "address"]:
            assert not (case.bundle / name).exists(), name
        assert not Path(path).exists()


class FIFOs:
    def __init__(self, case):
        self.paths = [case.dir / name for name in ("in", "out", "err")]
        fds = []
        for path in self.paths:
            os.mkfifo(path)
            fd = os.open(path, os.O_RDWR | os.O_NONBLOCK)
            case.addCleanup(os.close, fd)
            fds.append(fd)
        self.input, self.output, self.error = fds

    def fields(self, terminal=False, start=4):
        data = field(start, int(terminal))
        for i, path in enumerate(self.paths[:2 if terminal else 3], start+1):
            data += field(i, path)
        return data

    def expect(self, expected, fd=None):
        fd = self.output if fd is None else fd
        result = bytearray()
        while len(result) < len(expected):
            assert select.select([fd], [], [], 5)[0], (len(result), result[-128:])
            result.extend(os.read(fd, 65536))
        assert result == expected, (len(result), result[:80], result[-80:])


def sandbox_bundle(case, config, name, tenant="test", owner="pod"):
    from types import SimpleNamespace
    bundle = case.dir / tenant / name
    bundle.parent.mkdir(mode=0o711, exist_ok=True)
    bundle.mkdir(mode=0o700)
    config = dict(config, annotations={
        "io.kubernetes.cri.container-type": "sandbox" if name == owner else "container",
        "io.kubernetes.cri.sandbox-id": owner,
    })
    (bundle / "config.json").write_text(json.dumps(config))
    return SimpleNamespace(dir=case.dir, bundle=bundle, cmd=case.cmd)


def sandbox(case, proxy, network="none", *, shared_root=""):
    cfg = case.configure("python3", "-ISB", "-c", """
import socket, time, pathlib
pathlib.Path('/tmp/only-owner').touch()
with socket.socket() as listener:
    listener.bind(('127.0.0.1', 4106))
    listener.listen()
    with listener.accept()[0] as peer:
        peer.sendall(pathlib.Path('/proc/sys/kernel/random/boot_id').read_bytes())
time.sleep(30)
""", hostname="pod-name")
    pod = sandbox_bundle(case, cfg, "pod")
    cfg["hostname"] = "ignored"
    cfg["process"]["args"][-1] = """
import socket, time, pathlib, os
assert os.uname().nodename == 'pod-name'
assert not pathlib.Path('/tmp/only-owner').exists()
assert os.getpid() == 1
for attempt in range(150):
    try:
        conn = socket.create_connection(('127.0.0.1', 4106), 1)
        break
    except ConnectionRefusedError:
        time.sleep(0.01)
else:
    raise AssertionError('pod server unavailable')
with conn, conn.makefile('rb') as data:
    assert data.read() == pathlib.Path('/proc/sys/kernel/random/boot_id').read_bytes()
print('joined', flush=True)
time.sleep(30)
"""
    app = sandbox_bundle(case, cfg, "app")
    io = FIFOs(case)
    with service(pod, proxy, 2, task="pod", sandboxes=True, network=network, shared_root=shared_root) as (owner, *_), \
         service(app, proxy, task="app", sandboxes=True, network=network, shared_root=shared_root) as (member, *_):
        root = owner.call("Create", field(2, pod.bundle), version=2)[1]
        member.call("Create", field(2, app.bundle), code=3)
        owner.call("Start", version=2)
        if network == "none":
            path = app.bundle / "config.json"
            spec = json.loads(path.read_text())
            def references(pid):
                for item in spec["linux"]["namespaces"]:
                    kind = item["type"]
                    if kind in ("network", "uts", "ipc"):
                        item["path"] = f"/proc/{pid}/ns/{'net' if kind == 'network' else kind}"
                path.write_text(json.dumps(spec))
            references(os.getpid())
            member.call("Create", field(2, app.bundle), code=3)
            references(root)
        if network == "sandbox":
            other = sandbox_bundle(case, cfg, "mismatch")
            with service(other, proxy, task="mismatch", sandboxes=True) as (wrong, *_):
                wrong.call("Create", field(2, other.bundle), code=3)
                wrong.call("Shutdown")
        pid = member.call("Create", field(2, app.bundle) + io.fields())[1]
        member.call("Start")
        io.expect(b"joined\n")
        if shared_root:
            assert not list(shared_root.iterdir())
            record = app.bundle / ".bvisor/tasks/app/state.json"
            assert json.loads(record.read_text())["goferNetworkShared"]
        for ns in ("net", "uts", "ipc", "user", "pid", "mnt"):
            same = os.readlink(f"/proc/{root}/ns/{ns}") == os.readlink(f"/proc/{pid}/ns/{ns}")
            assert same == (ns not in ("pid", "mnt")), ns
        owner.call("Kill", field(3, 9))
        assert owner.call("Wait")[1] == 137
        assert member.call("Wait")[1] == 137
        for c in (member, owner):
            c.call("Delete")
            c.call("Shutdown")


def cni_restrictions(case, proxy):
    from types import SimpleNamespace
    spec = case.configure("/bin/true")
    spec["annotations"] = {"io.kubernetes.cri.container-type": "sandbox",
                           "io.kubernetes.cri.sandbox-id": "pod"}
    path = case.dir / "io.containerd.runtime.v2.task/test/pod"
    path.mkdir(parents=True)
    target = SimpleNamespace(dir=case.dir, bundle=path, cmd=case.cmd)
    parent = case.dir / "io.containerd.grpc.v1.cri/netns"
    parent.mkdir(parents=True)
    handle = parent / "cni-4fe05ab3-087c-9234-e2ec-e6dc114fe908"
    with service(target, proxy, task="pod", sandboxes=True, network="cni") as (shim, *_):
        def refused(reference):
            for entry in spec["linux"]["namespaces"]:
                if entry["type"] == "network":
                    entry["path"] = str(reference)
            (path / "config.json").write_text(json.dumps(spec))
            shim.call("Create", field(2, path), code=3)

        refused("")
        refused("/proc/self/ns/net")
        refused(handle)
        handle.touch()
        refused(handle)
        handle.unlink()
        handle.symlink_to("/proc/self/ns/net")
        refused(handle)
        parent.chmod(0o777)
        refused(handle)
        shim.call("Shutdown")


def sandbox_restrictions(case, proxy):
    cfg = case.configure("sleep", "30")
    pod = sandbox_bundle(case, cfg, "pod")
    with service(pod, proxy, task="pod", sandboxes=True) as (owner, *_):
        owner.call("Create", field(2, pod.bundle))
        owner.call("Start")
        (case.dir / "other").mkdir(mode=0o711)
        (case.dir / "other" / "pod").symlink_to(pod.bundle)
        for ident, tenant, enabled, target in [
                ("disabled", "test", False, "pod"), ("wrong", "other", True, "pod"),
                ("parent", "test", True, "../test/pod"), ("missing", "other", True, "absent")]:
            app = sandbox_bundle(case, cfg, ident, tenant, target)
            with service(app, proxy, task=ident, tenant=tenant, sandboxes=enabled) as (member, *_):
                member.call("Create", field(2, app.bundle), code=3)
                member.call("Shutdown")
        owner.call("Kill", field(3, 9))
        owner.call("Wait")
        owner.call("Delete")
        owner.call("Shutdown")
    private = sandbox_bundle(case, cfg, "private", owner="private")
    app = sandbox_bundle(case, cfg, "member", owner="private")
    with service(private, proxy, task="private") as (owner, *_), \
         service(app, proxy, task="member", sandboxes=True) as (member, *_):
        owner.call("Create", field(2, private.bundle))
        owner.call("Start")
        member.call("Create", field(2, app.bundle), code=3)
        member.call("Shutdown")
        owner.call("Kill", field(3, 9))
        owner.call("Wait")
        owner.call("Delete")
        owner.call("Shutdown")


def protocol(case, proxy):
    case.configure("/bin/sleep", "60")
    bundle = field(2, case.bundle)
    with service(case, proxy, 2) as (c, path, handle, invoke):
        invoke("start", ok=False)
        invoke("delete", ok=False)
        c.call("Create", field(2, case.dir), code=3)
        c.call("Create", bundle + field(6, case.bundle / "config.json"), code=3)
        fifo = case.dir / "named"
        os.mkfifo(fifo)
        link = case.dir / "link"
        link.symlink_to(fifo)
        c.call("Create", bundle + field(5, link), code=3)
        c.call("Create", bundle + field(4, 1), code=3)
        c.call("Create", bundle + field(3, field(1, "overlay")), code=3)
        c.call("Start", code=5)
        c.call("Connect", task="another", code=5)
        c.call("Connect", version=4, code=12)
        for data in [(0, 2, 1, 0), (0, 1, 2, 0), (4194305, 1, 1, 0)]:
            other = Client(path)
            with other.sock:
                other.sock.sendall(struct.pack("!IIBB", *data))
                assert other.sock.recv(1) == b""
        other = Client(path)
        with other.sock:
            other.sock.sendall(b"\x00\x00")
            pid = c.call("Create", bundle, version=2)[1]
            c.call("Create", bundle, code=6)
            assert c.call("State")[4] == 1
            c.call("Shutdown", code=9)
            c.call("ResizePty", code=9)
            c.call("Wait", code=4, deadline=5_000_000)
            wait = c.send("Wait")
            assert c.call("Start")[1] == pid
            c.call("Start", code=9)
        other = Client(path)
        with other.sock:
            other.send("Wait")
            assert other.call("State")[4] == 2
        c.call("Pause")
        assert c.call("State")[4] == 4
        c.call("Pause", code=9)
        c.call("Resume")
        assert message(c.call("Pids")[1])[1] == pid
        assert message(c.call("Stats")[1])[1] == b"io.containerd.cgroups.v2.Metrics"
        c.call("Delete", code=9)
        c.call("Kill", field(3, 15))
        assert c.receive(wait)[1] == 143
        state = c.call("State")
        assert state[4] == 3 and state[9] == 143
        assert c.call("Delete")[2] == 143
        c.call("Shutdown")
        gone(handle)


def network(case, proxy, mode):
    cfg = case.configure("python3", "-ISB", "-c", r"""
import errno, os, socket, sys
relay = sys.argv[1] == 'sandbox'
assert ('eth0:' in open('/proc/net/dev').read()) == relay
for protocol, allowed in ((0, ('route', 'all')), (4, ('diag', 'all')), (15, ('uevent', 'all')), (16, ())):
    try:
        sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, protocol)
    except OSError as exc:
        assert exc.errno in (errno.EPERM, errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT), exc
        assert sys.argv[2] not in allowed, protocol
    else:
        assert sys.argv[2] in allowed, protocol
        sock.bind((0, 0))
        assert sock.getsockname() == (os.getpid(), 0)
        sock.close()
if relay:
    for family, gateway, proto, req, resp in ((2, '192.0.2.1', 1, 8, 0), (10, '2001:db8::1', 58, 128, 129)):
        with socket.socket(family, socket.SOCK_DGRAM, proto) as ping:
            ping.settimeout(2)
            ping.sendto(bytes([req, 0, 0, 0, 0, 0, 0, 1]) + b'shim', (gateway, 0))
            data, peer = ping.recvfrom(64)
            assert peer[0] == gateway and data[0] == resp and data[8:] == b'shim'
""", mode, "")
    cfg["process"]["env"].extend(["BVISOR_SHIM_NETWORK=host", "BVISOR_SHIM_NETLINK=all"])
    for protocol in ("none", "route", "diag", "uevent", "all"):
        cfg["process"]["args"][-1] = protocol
        case.save(cfg)
        with service(case, proxy, network=mode, netlink=protocol) as (c, *_):
            c.call("Create", field(2, case.bundle))
            c.call("Start")
            assert c.call("Wait").get(1, 0) == 0, (mode, protocol)
            c.call("Delete")
            c.call("Shutdown")


def cpu_affinity(case, proxy):
    cpus = os.sched_getaffinity(0)
    first, last = min(cpus), max(cpus)
    spec = case.configure("/bin/sleep", "60")
    spec["process"]["cpuAffinity"] = {
        "createRuntime": str(first), "createContainer": str(last), "startContainer": str(first),
    }
    case.save(spec)
    with service(case, proxy) as (c, _, handle, _invoke):
        manager = c.call("Connect")[1]
        pid = c.call("Create", field(2, case.bundle))[1]
        assert os.sched_getaffinity(pid) == {last}
        assert os.sched_getaffinity(manager) == cpus
        c.call("Start")
        assert os.sched_getaffinity(pid) == {first}
        url = "types.containerd.io/opencontainers/runtime-spec/1/Process"
        target = field(2, "worker")
        proc = dict(spec["process"], cpuAffinity={"execRuntime": str(first), "execContainer": str(last)})
        c.call("Exec", target + field(7, field(1, url) + field(2, json.dumps(proc))))
        worker = c.call("Start", target)[1]
        assert os.sched_getaffinity(worker) == {last}
        assert os.sched_getaffinity(manager) == cpus
        assert os.sched_getaffinity(pid) == {first}
        for job in (target, b""):
            c.call("Kill", job + field(3, 9))
            assert c.call("Wait", job)[1] == 137
            c.call("Delete", job)
        c.call("Shutdown")
        gone(handle)


def platform(case, proxy):
    traced = os.environ.get("RB_PLATFORM") != "notify"
    # The daemon selects the interception platform. The guest's environment
    # cannot override it. Check the syscall from inside a real shim task.
    spec = case.configure("python3", "-ISB", "-c", """
import ctypes as c, errno, os, signal, sys
lib = c.PyDLL(None, use_errno=True)
args = (c.c_ulong * 11)(0, 0, 0, 0, signal.SIGCHLD)
pid = lib.syscall(435, args, 88)
if pid == 0:
    os._exit(42)
if sys.argv[1] == 'ptrace':
    assert pid > 1 and os.waitpid(pid, 0) == (pid, 42 << 8)
else:
    assert pid == -1 and c.get_errno() == errno.ENOSYS
""", "ptrace" if traced else "notify")
    spec["process"]["env"].append("BVISOR_SHIM_PLATFORM=" + ("notify" if traced else "ptrace"))
    case.save(spec)
    with service(case, proxy) as (c, _, handle, _invoke):
        c.call("Create", field(2, case.bundle))
        c.call("Start")
        assert c.call("Wait").get(1, 0) == 0
        c.call("Delete")
        c.call("Shutdown")
        gone(handle)


def shutdown(case, proxy):
    case.configure("/bin/true")
    with service(case, proxy) as (_, path, handle, _invoke):
        # Leave the initial peer open. The requester should have time to
        # dispatch the reply before hangup, even with no events to flush.
        other = Client(path)
        with other.sock:
            start = time.monotonic()
            other.call("Shutdown")
            readable = select.select([other.sock], [], [], 0.015)[0]
            assert not readable or time.monotonic() - start >= 0.09, "shutdown raced the reply"
            gone(handle)
            assert other.sock.recv(1) == b""


def late_reader(case, proxy):
    case.configure("/bin/sh", "-c", "echo attached")
    fifo = case.dir / "later"
    os.mkfifo(fifo)
    body = field(2, case.bundle) + field(6, fifo)
    with service(case, proxy) as (c, _, handle, _invoke):
        # An abandoned reader must not hang the manager or leave a task.
        c.call("Create", body, code=13)
        c.call("State", code=5)
        stream = c.send("Create", body)
        assert not select.select([c.sock], [], [], 0.04)[0]
        reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
        case.addCleanup(os.close, reader)
        assert c.receive(stream)[1] > 0
        c.call("Start")
        assert c.call("Wait").get(1, 0) == 0
        assert os.read(reader, 100) == b"attached\n"
        assert os.read(reader, 1) == b""
        c.call("Delete")
        c.call("Shutdown")
        gone(handle)


def terminal(case, proxy, exec_job):
    io = FIFOs(case)
    args = ["python3", "-ISB", "-c", """
import os, sys, termios, tty
assert all(os.isatty(i) for i in (0, 1, 2))
assert os.tcgetpgrp(0) == os.getpgrp()
os.tcsetpgrp(0, os.getpgrp())
original = termios.tcgetattr(0)
tty.setraw(0)
assert not (termios.tcgetattr(1)[3] & termios.ICANON)
termios.tcsetattr(0, termios.TCSADRAIN, original)
assert os.get_terminal_size(1) == (87, 29)
termios.tcsetwinsize(0, (30, 91))
assert os.get_terminal_size(1) == (91, 30)
if sys.argv[1] == 'init':
    tty = os.open('/dev/console', os.O_RDWR | os.O_NOCTTY)
    assert os.path.sameopenfile(tty, 0) and os.isatty(tty)
else:
    assert not os.path.lexists('/dev/console')
    tty = 0
os.write(2, b'ready\\n')
assert os.read(0, 9) == b'hello\\n'
assert os.get_terminal_size(tty) == (132, 48)
os.write(1, b'x' * 262144 + b'last\\n')
""", "exec" if exec_job else "init"]
    spec = case.configure(*(["/bin/sleep", "60"] if exec_job else args))
    proc = spec["process"]
    proc.update(terminal=True, args=args, consoleSize={"width": 80, "height": 24})
    if not exec_job:
        case.save(spec)
    with service(case, proxy) as (c, path, handle, _):
        target = b""
        if exec_job:
            c.call("Create", field(2, case.bundle))
            c.call("Start")
            target = field(2, "console")
            url = "types.containerd.io/opencontainers/runtime-spec/1/Process"
            spec_body = field(7, field(1, url) + field(2, json.dumps(proc)))
            c.call("Exec", target + spec_body, code=3)
            c.call("Exec", target + io.fields(True, 3) + spec_body)
            c.call("Exec", target + io.fields(True, 3) + spec_body, code=6)
        else:
            c.call("Create", field(2, case.bundle) + io.fields(True))
        assert c.call("State", target)[8] == 1
        c.call("ResizePty", target + field(3, 65536), code=3)
        c.call("ResizePty", target + field(3, 87) + field(4, 29))
        wait = c.send("Wait", target)
        pid = c.call("Start", target)[1]
        io.expect(b"ready\r\n")
        c.call("ResizePty", target + field(3, 132) + field(4, 48))
        os.write(io.input, b"hello\n")
        time.sleep(0.04)
        other = Client(path)
        with other.sock:
            assert other.call("State", target)[3] == pid
            other.call("CloseIO", target + field(3, 1))
        io.expect(b"hello\r\n" + b"x" * 262144 + b"last\r\n")
        assert c.receive(wait).get(1, 0) == 0
        c.call("ResizePty", target, code=9)
        assert c.call("Delete", target).get(2, 0) == 0
        if exec_job:
            c.call("Kill", field(3, 9))
            assert c.call("Wait")[1] == 137
            c.call("Delete")
        c.call("Shutdown")
        gone(handle)


def checkpoint(case, proxy):
    io = FIFOs(case)
    spec = case.configure("python3", "-ISB", "-c", """
import ctypes as c, mmap, signal, os
signal.signal(signal.SIGINT, signal.SIG_DFL)
page = mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE)
addr = c.c_void_p(c.addressof(c.c_char.from_buffer(page)))
assert c.CDLL(None).madvise(addr, 4096, 18) == 0
page[0] = 72
os.write(1, b'ready\\n')
assert os.read(0, 1) == b'r'
assert page[0] == 72
pid = os.fork()
if not pid:
    os._exit(page[0])
assert os.waitpid(pid, 0) == (pid, 0)
os.write(1, b'resumed\\n')
""")
    spec["process"]["env"].append("LC_ALL=C")
    case.save(spec)
    image = case.dir / "image"
    with service(case, proxy) as (c, _, handle, _invoke):
        body = field(2, case.bundle) + io.fields()
        c.call("Create", body)
        c.call("Start")
        io.expect(b"ready\n")
        c.call("Checkpoint", field(2, image))
        assert (image / "state.img").stat().st_size > 0
        assert c.call("Wait").get(1, 0) == 0
        c.call("Delete")
        pid = c.call("Create", body + field(8, image))[1]
        assert c.call("State")[4] == 1
        os.write(io.input, b"r")
        assert not select.select([io.output, io.error], [], [], 0.08)[0]
        assert c.call("Start")[1] == pid
        io.expect(b"resumed\n")
        assert c.call("Wait").get(1, 0) == 0
        c.call("Delete")
        c.call("Shutdown")
        gone(handle)


def recovery(case, proxy):
    case.configure("/bin/sleep", "60")
    with service(case, proxy) as (c, path, handle, invoke):
        pid = c.call("Create", field(2, case.bundle))[1]
        c.call("Start")
        guest = os.pidfd_open(pid)
        case.addCleanup(os.close, guest)
        signal.pidfd_send_signal(handle, signal.SIGKILL)
        gone(handle)
        invoke("delete", namespace="different", ok=False)
        assert Path(path).exists() and not select.select([guest], [], [], 0)[0]
        result = message(invoke("delete"))
        assert result[1] == pid and result[2] == 137 and result[3], result
        gone(guest)
        assert not Path(path).exists()
        assert message(invoke("delete"))[2] == 137


def snapshot(case, proxy):
    from benchmark import bundle_at
    io = FIFOs(case)
    spec = bundle_at(case.bundle, ["/bin/sh", "-ec",
                     "test -f /flag; sleep 25 & echo ready; wait"])
    spec["root"]["readonly"] = False
    case.save(spec)
    origin = case.dir / "snapshot"
    (case.bundle / "rootfs").rename(origin)
    (origin / "flag").write_text("source")
    mount = field(1, "bind") + field(2, origin) + field(4, "rbind") + field(4, "ro")
    body = field(2, case.bundle) + field(3, mount) + io.fields()
    with service(case, proxy) as (c, _, handle, _invoke):
        c.call("Create", body + field(3, mount), code=3)
        pid = c.call("Create", body)[1]
        c.call("Start")
        io.expect(b"ready\n")
        stream = c.send("Pids")
        # Pids is repeated, keep every field rather than the final one.
        pids = [message(data)[1] for _, data in c.receive(stream, repeated=True)]
        assert len(pids) == 2 and pid in pids, pids
        child = next(candidate for candidate in pids if candidate != pid)
        assert Path(f"/proc/{child}/status").read_text().split("PPid:\t")[1].splitlines()[0] == str(pid)
        c.call("Kill", field(3, 9) + field(4, 1))
        assert c.call("Wait")[1] == 137
        assert not c.call("Pids")
        c.call("Delete")
        c.call("Shutdown")
        gone(handle)


def private_layer(case, proxy):
    from benchmark import bundle_at
    io = FIFOs(case)
    cfg = bundle_at(case.bundle, ["/bin/sh", "-ec", """
        cat /config
        echo private >/config
        echo local >/new
        cat /config /new
    """])
    path = case.dir / "data"
    path.write_text("original\n")
    link = case.dir / "source"
    link.symlink_to(path)
    cfg["root"]["readonly"] = False
    cfg["process"]["env"].append("BVISOR_SHIM_OVERLAY=none")
    cfg["mounts"].append(dict(type="bind", source=str(link), destination="/config",
                              options=["rbind", "rw", "rprivate"]))
    case.save(cfg)
    request = field(2, case.bundle) + io.fields()
    with service(case, proxy, overlay="all:memory,size=2M") as (c, _, handle, _invoke):
        link.unlink()
        directory = case.dir / "inputs"
        directory.mkdir()
        link.symlink_to(directory)
        c.call("Create", request, code=3)
        link.unlink()
        link.symlink_to(path)
        c.call("Create", request)
        c.call("Start")
        io.expect(b"original\nprivate\nlocal\n")
        assert c.call("Wait").get(1, 0) == 0
        c.call("Delete")
        c.call("Shutdown")
        gone(handle)
    assert path.read_text() == "original\n"
    assert not (case.bundle / "rootfs" / "new").exists()
    assert not (case.bundle / "rootfs" / "config").exists()


def overlay(case, proxy):
    from benchmark import bundle_at
    io = FIFOs(case)
    spec = bundle_at(case.bundle, ["/bin/sh", "-ec",
                     "if (echo bad >/flag) 2>/dev/null; then exit 13; fi; cat /flag"])
    spec["root"]["readonly"] = False
    case.save(spec)
    store = case.dir / "layers" / "snapshots"
    low, high = (store / str(i) / "fs" for i in (1, 2))
    low.parent.mkdir(parents=True)
    (case.bundle / "rootfs").rename(low)
    (low / "flag").write_text("base\n")
    high.mkdir(parents=True)
    (high / "flag").write_text("top\n")
    alias = store / "3"
    alias.symlink_to(high.parent, target_is_directory=True)
    link = case.dir / "link"
    link.symlink_to(store.parent, target_is_directory=True)

    def request(paths, *extra):
        mount = field(1, "overlay") + field(2, "overlay")
        for option in ("userxattr", "index=off", f"lowerdir={paths}", *extra):
            mount += field(4, option)
        return field(2, case.bundle) + field(3, mount) + io.fields()

    with service(case, proxy) as (c, _, handle, _invoke):
        layers = f"{high}:{low}"
        # Reject symlinks in both the store and individual layer paths.
        c.call("Create", request(layers.replace(str(store.parent), str(link))), code=3)
        c.call("Create", request(f"{alias}/fs:{low}"), code=3)
        c.call("Create", request(layers, "upperdir=/tmp"), code=3)
        c.call("Create", request(layers, "rw"), code=3)
        c.call("Create", request(layers))
        c.call("Start")
        io.expect(b"top\n")
        assert c.call("Wait").get(1, 0) == 0
        c.call("Delete")
        c.call("Shutdown")
        gone(handle)
    assert (low / "flag").read_text() == "base\n"
    assert (high / "flag").read_text() == "top\n"


def resources(case, proxy, *, systemd=False):
    spec = case.configure("/bin/sleep", "25")
    spec["linux"]["resources"] = {"pids": {"limit": 20}, "memory": {"limit": 134217729, "checkBeforeUpdate": True}}
    case.save(spec)
    parent = Path(os.environ["RB_CGROUP_ROOT"])
    with service(case, proxy, cgroup="" if systemd else str(parent), systemd=systemd) as (c, _, handle, _invoke):
        def limit():
            metrics = message(message(c.call("Stats")[1])[2])
            return message(metrics[1])[2]

        pid = c.call("Create", field(2, case.bundle))[1]
        c.call("Start")
        if systemd:
            where = Path(f"/proc/{pid}/cgroup").read_text().strip()
            assert "/app.slice/bvisor-" in where and where.endswith(".scope/guest"), where
            parent = Path("/sys/fs/cgroup" + where[3:])
        assert limit() == 20
        metrics = message(message(c.call("Stats")[1])[2])
        cpu, memory, events = (message(metrics[key]) for key in (2, 4, 8))
        assert memory[33] == 134217728
        assert set(memory) >= set(range(1, 38))
        assert set(cpu) >= set(range(1, 7)) and cpu[1] > 0
        assert set(events) == set(range(1, 6))
        if (parent / "memory.peak").exists():
            assert memory[36] > 0
        if (parent / "memory.swap.max").exists():
            assert memory[35] == 0
        for name, section, key in (("cpu", cpu, 7), ("memory", memory, 38), ("io", message(metrics[6]), 2)):
            if (parent / f"{name}.pressure").exists():
                pressure = message(section[key])
                for kind in (1, 2):
                    data = message(pressure[kind])
                    for index in (1, 2, 3):
                        assert type(data[index]) is float and 0 <= data[index] <= 100
                    assert type(data[4]) is int and data[4] >= 0
        url = "types.containerd.io/opencontainers/runtime-spec/1/LinuxResources"
        assert memory[32] > 0
        for settings in ({"memory": {"limit": 0}}, {"unified": {"memory.max": "0"}}):
            resource = json.dumps(dict(settings, pids={"limit": 15}))
            c.call("Update", field(2, field(1, url) + field(2, resource)), code=3)
            assert limit() == 20
            assert message(message(message(c.call("Stats")[1])[2])[4])[33] == 134217728
        for value, status, expected in [(10, 0, 10), (-2, 3, 10), (18, 0, 18)]:
            resource = json.dumps({"pids": {"limit": value}})
            c.call("Update", field(2, field(1, url) + field(2, resource)), code=status)
            assert limit() == expected
        for devices, status, expected in [([{"allow": False}], 3, 18), ([], 0, 14)]:
            resource = json.dumps({"devices": devices, "pids": {"limit": 14}})
            c.call("Update", field(2, field(1, url) + field(2, resource)), code=status)
            assert limit() == expected
        c.call("Kill", field(3, 9))
        c.call("Wait")
        c.call("Delete")
        c.call("Shutdown")
        gone(handle)
