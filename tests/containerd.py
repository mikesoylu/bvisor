"""Exercise a real, disposable containerd and ctr, including daemon restart."""
import argparse
import contextlib
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import pty
import select
import subprocess
import sys
import tarfile
import tempfile
import termios
import time

from benchmark import bundle_at


def ctr(*args, stdin=b""):
    result = subprocess.run(["ctr", *args], input=stdin, capture_output=True, timeout=15)
    assert result.returncode == 0, (args, result.stdout, result.stderr)
    return result


def eventually(check):
    deadline = time.monotonic() + 6
    while not check():
        assert time.monotonic() < deadline, check
        time.sleep(0.03)


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


@contextlib.contextmanager
def daemon(unpack=False):
    command = ["containerd", "--config", "service.toml"]
    if not unpack:
        command = ["setpriv", "--ambient-caps=-all", "--inh-caps=-all", *command]
    elif os.environ.get("BVISOR_SHIM_CNI_DNS"):
        # Only the test DNS server needs to bind port 53.
        command = ["setpriv", "--ambient-caps=-net_bind_service", "--inh-caps=-net_bind_service", *command]
    with open("service.log", "ab") as log, open("events.txt", "ab") as events:
        server = subprocess.Popen(command,
                                  stdout=log, stderr=log, stdin=subprocess.DEVNULL)
        try:
            eventually(lambda: Path("cd.sock").is_socket() or server.poll() is not None)
            assert server.poll() is None
            ctr("version")
            observer = subprocess.Popen(["ctr", "events"], stdout=events, stderr=log)
            try:
                time.sleep(0.15)
                assert observer.poll() is None
                yield
            finally:
                stop(observer)
        finally:
            stop(server)


def config(*args):
    spec = json.loads(Path("config.json").read_text())
    spec["process"]["args"] = args
    spec["root"]["path"] = "/"
    Path("config.json").write_text(json.dumps(spec))


def task(status, expected="smoke"):
    out = ctr("tasks", "list").stdout.decode().splitlines()
    name, pid, actual = out[1].split()
    assert name == expected and actual == status, out
    return pid


def stream():
    for line in Path("events.txt").read_text().splitlines():
        if " /tasks/" in line:
            event, payload = line.split(" /tasks/")[1].split(" ", 1)
            obj = json.loads(payload)
            if obj["container_id"] == "smoke":
                yield event, obj


def terminal_job():
    # Keep the master open while ctr copies stdin. A script(1) wrapper
    # can inject a control character into the guest on pipe EOF.
    master, slave = pty.openpty()
    try:
        try:
            termios.tcsetwinsize(slave, (29, 87))
            # ctr sends its initial ResizePty after Start. Wait for it
            # in the guest so a fast exit cannot race the client RPC.
            command = """import os, time
assert all(os.isatty(i) for i in range(3))
until = time.monotonic() + 5
while os.get_terminal_size(0) != (87, 29):
    assert time.monotonic() < until, os.get_terminal_size(0)
    time.sleep(0.01)
print("terminal")
print(os.uname().release)
"""
            job = subprocess.run(["ctr", "tasks", "exec", "--tty", "--exec-id", "tty", "smoke",
                                  "/usr/bin/python3", "-ISB", "-c", command],
                                 stdin=slave, stdout=slave, stderr=slave, timeout=12)
        finally:
            os.close(slave)
        data = bytearray()
        while select.select([master], [], [], 1)[0]:
            try:
                chunk = os.read(master, 4096)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                break
            if not chunk:
                break
            data.extend(chunk)
        assert job.returncode == 0 and data.replace(b"\r", b"") == b"terminal\n6.1.0-bvisor\n", data
    finally:
        os.close(master)


def local_image(root, snapshotter, command=None):
    """Construct an OCI image with a file replaced by the second layer."""
    name = "local.invalid/bvisor/smoke:test"
    media = "application/vnd.oci.image."

    def put(path, data):
        member = tarfile.TarInfo(path)
        member.size = len(data)
        archive.addfile(member, io.BytesIO(data))

    def store(kind, data):
        if isinstance(data, dict):
            data = json.dumps(data).encode()
        digest = hashlib.sha256(data).hexdigest()
        put(f"blobs/sha256/{digest}", data)
        return {"mediaType": media + kind, "size": len(data), "digest": f"sha256:{digest}"}

    (root / "revision").write_text("base\n")
    raw, delta = io.BytesIO(), io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as layer:
        layer.add(root, arcname=".")
    (root / "revision").write_text("from-image\n")
    with tarfile.open(fileobj=delta, mode="w") as layer:
        layer.add(root / "revision", arcname="revision")
    (root / "revision").unlink()
    with tarfile.open("guest.tar", "w") as archive:
        put("oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
        blobs = [store("layer.v1.tar", buf.getvalue()) for buf in (raw, delta)]
        cfg = store("config.v1+json", {
            "architecture": "amd64", "os": "linux",
            "config": {"Env": ["PATH=/bin"], "Cmd": command or ["/bin/sh", "-ec", "cat /revision; uname -r"]},
            "rootfs": {"type": "layers", "diff_ids": [blob["digest"] for blob in blobs]},
        })
        meta = store("manifest.v1+json", {
            "schemaVersion": 2, "mediaType": media + "manifest.v1+json", "config": cfg, "layers": blobs,
        })
        meta["annotations"] = {"io.containerd.image.name": name, "org.opencontainers.image.ref.name": "test"}
        put("index.json", json.dumps({"schemaVersion": 2, "manifests": [meta]}).encode())
    with daemon(unpack=True):
        ctr("images", "import", "--local", "--snapshotter", snapshotter, "guest.tar")
    return name


def generated(root, image, snapshotter):
    # ctr normally requests cpu.shares = 1024 even without a controller.
    # Only the resource test requires an explicitly delegated subtree.
    run = ["run", "--runtime", "io.containerd.bvisor.v1", "--rootfs"]
    readonly = ["--rm", "--read-only", "--cpu-shares", "0"]
    job = ctr(*run, *readonly, "--env", "MODE=generated", root, "generated", "/bin/sh", "-ec",
              'test -c /dev/ptmx; echo "$MODE" >/run/test; /bin/cat /run/test; /bin/uname -r')
    assert (job.stdout, job.stderr) == (b"generated\n6.1.0-bvisor\n", b""), job
    assert not (root / "run/test").exists()
    private = bool(os.environ.get("BVISOR_SHIM_OVERLAY"))
    if private or not os.environ.get("BVISOR_SHIM_PROXY"):
        ctr(*run, "--rm", "--cpu-shares", "0", root, "writable", "/bin/sh", "-ec", "echo persist >/result")
        if private:
            assert not (root / "result").exists()
        else:
            assert (root / "result").read_bytes() == b"persist\n"
    if image:
        opts = ["--runtime", "io.containerd.bvisor.v1", "--snapshotter", snapshotter]
        job = ctr("run", *opts, *readonly, image, "reader")
        assert (job.stdout, job.stderr) == (b"from-image\n6.1.0-bvisor\n", b""), job
        if private or not os.environ.get("BVISOR_SHIM_PROXY"):
            first = ctr("run", *opts, "--cpu-shares", "0", image, "writer", "/bin/sh", "-ec",
                        "cat /revision; echo changed >/revision; echo one >/result")
            assert first.stdout == b"from-image\n" and not first.stderr, first
            second = ctr("tasks", "start", "writer")
            expected = b"from-image\n" if private else b"changed\n"
            assert second.stdout == expected and not second.stderr, second
            ctr("containers", "rm", "writer")
            new = ctr("run", *opts, *readonly, image, "fresh", "/bin/sh", "-ec", "test ! -e /result; cat /revision")
            assert new.stdout == b"from-image\n" and not new.stderr, new
        ctr("images", "rm", image)
    parent = os.environ.get("BVISOR_SHIM_CGROUP_ROOT")
    if parent:
        ctr(*run, "-d", "--null-io", "--cpu-shares", "2048", "--memory-limit", "104857600",
            "--read-only", root, "limited", "/bin/sleep", "60")
        pid = task("RUNNING", "limited")
        cgroup = Path(f"/proc/{pid}/cgroup").read_text().strip()
        assert cgroup.startswith("0::/"), cgroup
        path = Path("/sys/fs/cgroup") / cgroup[4:]
        assert path.parent == Path(parent) and path.name.startswith("bvisor-"), path
        assert (path / "cpu.weight").read_text().strip() == "79"
        assert (path / "memory.max").read_text().strip() == "104857600"
        ctr("tasks", "kill", "-s", "SIGTERM", "limited")
        eventually(lambda: b"STOPPED" in ctr("tasks", "list").stdout)
        ctr("tasks", "delete", "limited")
        ctr("containers", "rm", "limited")
        eventually(lambda: not path.exists())


def shared_sandbox(run):
    spec = Path("config.json")
    original = spec.read_bytes()

    def launch(name, program):
        body = json.loads(original)
        body["root"]["path"] = "/"
        body["hostname"] = "demo-pod" if name == "pod" else "ignored"
        body["annotations"] = {"io.kubernetes.cri.sandbox-id": "pod",
                               "io.kubernetes.cri.container-type": "sandbox" if name == "pod" else "container"}
        body["process"]["args"] = ["python3", "-ISB", "-c", program]
        spec.write_text(json.dumps(body))
        ctr(*run, "-d", "--null-io", name)

    try:
        launch("pod", """
import socket, pathlib, time
pathlib.Path('/tmp/pod-only').touch()
with socket.socket() as listener:
    listener.bind(('127.0.0.1', 4621))
    listener.listen()
    with listener.accept()[0] as client:
        client.sendall(pathlib.Path('/proc/sys/kernel/random/boot_id').read_bytes())
time.sleep(60)
""")
        launch("member", "import time; time.sleep(60)")
    finally:
        spec.write_bytes(original)
    result = ctr("tasks", "exec", "--exec-id", "check", "member", "python3", "-ISB", "-c", """
import os, pathlib, socket, sys, time
assert os.uname().nodename == 'demo-pod'
assert not pathlib.Path('/tmp/pod-only').exists()
if sys.argv[1] == 'sandbox':
    assert 'eth0:' in pathlib.Path('/proc/net/dev').read_text()
    with socket.socket(2, socket.SOCK_DGRAM, 1) as ping:
        ping.settimeout(2)
        ping.sendto(bytes([8,0,0,0,0,0,0,1]) + b'pod', ('192.0.2.1', 0))
        data, peer = ping.recvfrom(64)
        assert peer[0] == '192.0.2.1' and data[0] == 0 and data[8:] == b'pod'
else:
    assert 'eth0:' not in pathlib.Path('/proc/net/dev').read_text()
if sys.argv[2] == 'all':
    for proto in (0, 4):
        with socket.socket(16, 3, proto) as query:
            query.bind((0, 0))
            assert query.getsockname() == (os.getpid(), 0)
for _ in range(200):
    try:
        client = socket.create_connection(('127.0.0.1', 4621), 1)
        break
    except ConnectionRefusedError:
        time.sleep(0.01)
else:
    raise AssertionError('pod server unavailable')
with client, client.makefile('rb') as data:
    assert data.read() == pathlib.Path('/proc/sys/kernel/random/boot_id').read_bytes()
print('shared')
""", os.environ["BVISOR_SHIM_NETWORK"], os.environ["BVISOR_SHIM_NETLINK"])
    assert (result.stdout, result.stderr) == (b"shared\n", b""), result
    ctr("tasks", "kill", "-s", "SIGKILL", "pod")
    eventually(lambda: ctr("tasks", "list").stdout.count(b"STOPPED") == 2)
    for name in ("member", "pod"):
        ctr("tasks", "delete", name)
        ctr("containers", "rm", name)
    print("containerd passed separate sandbox and member shims, loopback, exec and owner exit")


def exercise(runtime, snapshotter):
    root = Path.cwd()
    uid, gid = os.getuid(), os.getgid()
    assert os.getpid() == 1 and not Path("/proc/2").exists()
    Path("containerd-shim-bvisor-v1").symlink_to(runtime)
    os.environ.update(XDG_RUNTIME_DIR=str(root), PATH=f"{root}:{os.environ['PATH']}",
                      CONTAINERD_ADDRESS=str(root / "cd.sock"), CONTAINERD_NAMESPACE="rbdemo")
    Path("service.toml").write_text(f"""version = 3
root = '{root}/root'
state = '{root}/state'
temp = '{root}/temp'
disabled_plugins = ['io.containerd.grpc.v1.cri','io.containerd.cri.v1.runtime',
                    'io.containerd.cri.v1.images','io.containerd.nri.v1.nri']
[grpc]
address = '{root}/cd.sock'
uid = {uid}
gid = {gid}
[ttrpc]
address = '{root}/events.sock'
uid = {uid}
gid = {gid}
""")
    base = root / "os"
    bundle_at(base, ["/bin/true"])
    filesystem = base / "rootfs"
    (filesystem / "run").mkdir()
    image = local_image(filesystem, snapshotter) if snapshotter else None
    subprocess.run([runtime, "spec"], check=True)
    run = ["run", "--runtime", "io.containerd.bvisor.v1", "--config", root / "config.json"]
    command = 'read line; echo "$line output"; echo second >&2; uname -r'
    output = b"test-stdin output\n6.1.0-bvisor\n"
    with daemon():
        generated(filesystem, image, snapshotter)
        if os.environ["BVISOR_SHIM_SANDBOXES"] == "true":
            shared_sandbox(run)
        config("/bin/sh", "-ec", command)
        result = ctr(*run, "--rm", "foreground", stdin=b"test-stdin\n")
        assert (result.stdout, result.stderr) == (output, b"second\n"), result
        config("/bin/sleep", "60")
        ctr(*run, "-d", "--null-io", "smoke")
        pid = task("RUNNING")
        tracer = next(line.split()[1] for line in Path(f"/proc/{pid}/status").read_text().splitlines()
                      if line.startswith("TracerPid:"))
        assert (int(tracer) > 0) == (os.environ.get("BVISOR_SHIM_PLATFORM") != "notify"), tracer
        eventually(lambda: [name for name, _ in stream()] == ["create", "start"])
    with daemon():
        assert task("RUNNING") == pid
        assert ctr("tasks", "ps", "smoke").stdout.splitlines()[1].split()[0].decode() == pid
        ctr("tasks", "pause", "smoke")
        assert task("PAUSED") == pid
        ctr("tasks", "resume", "smoke")
        assert task("RUNNING") == pid
        metrics = ctr("tasks", "metrics", "smoke").stdout
        assert b"pids.current" in metrics and b"cpu.usage_usec" in metrics, metrics
        result = ctr("tasks", "exec", "--exec-id", "one", "smoke",
                     "/bin/sh", "-ec", command, stdin=b"test-stdin\n")
        assert (result.stdout, result.stderr) == (output, b"second\n"), result
        terminal_job()
        ctr("tasks", "kill", "-s", "SIGTERM", "smoke")
        eventually(lambda: b"STOPPED" in ctr("tasks", "list").stdout)
        ctr("tasks", "delete", "smoke")
        ctr("containers", "rm", "smoke")
        eventually(lambda: len(list(stream())) >= 14)
        names, records = zip(*stream())
        jobs = ("exec-added", "exec-started", "exit", "delete")
        assert names == ("create", "start", "paused", "resumed", *jobs, *jobs, "exit", "delete"), names
        for job, at in (("one", 4), ("tty", 8)):
            assert records[at]["exec_id"] == records[at+1]["exec_id"] == job
            assert records[at+2]["id"] == records[at+3]["id"] == job
            assert records[at+1]["pid"] == records[at+2]["pid"] == records[at+3]["pid"]
        for record in records[-2:]:
            assert str(record["pid"]) == pid and record["exit_status"] == 143, record
        for kind in ("tasks", "containers"):
            assert not ctr(kind, "list", "-q").stdout.strip(), kind
        eventually(lambda: not list(root.glob("bvisor-*/s-*")))
    if snapshotter:
        print(f"{snapshotter} snapshotter passed layered OCI image import and launch")
    if os.environ.get("BVISOR_SHIM_CGROUP_ROOT"):
        print("verified CPU and memory controls on a generated task")
    print("containerd passed generated rootfs, foreground IO, restart, pause, metrics, exec, PTY, signals and 14 events")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, default=Path("./runb"))
    parser.add_argument("--bin-dir", type=Path, help="directory containing containerd and ctr")
    parser.add_argument("--proxy", choices=["shared", "exclusive"])
    parser.add_argument("--private-writes", action="store_true", help="private writable root per task")
    parser.add_argument("--platform", choices=["notify", "auto", "ptrace", "systrap"])
    parser.add_argument("--sandboxes", action="store_true", help="exercise membership across two shims")
    parser.add_argument("--relay", action="store_true",
                        help="test a shared network relay and read-only netlink in the private test namespace")
    parser.add_argument("--image", nargs="?", const="native", choices=["native", "overlayfs"],
                        help="import a local image through the selected snapshotter (default native)")
    parser.add_argument("--cgroup-root", type=Path, help="delegated cgroup v2 parent with CPU and memory controllers")
    args = parser.parse_args()
    env = dict(os.environ, BVISOR_SHIM_PROXY=args.proxy or "")
    env.pop("BVISOR_SHIM_PLATFORM", None)
    if args.platform:
        env["BVISOR_SHIM_PLATFORM"] = args.platform
    env["BVISOR_SHIM_SANDBOXES"] = "true" if args.sandboxes or args.relay else "false"
    env["BVISOR_SHIM_NETWORK"] = "sandbox" if args.relay else "none"
    env["BVISOR_SHIM_CNI_FORWARD"] = ""
    env["BVISOR_SHIM_CNI_INGRESS"] = ""
    env["BVISOR_SHIM_CNI_INGRESS6"] = ""
    env["BVISOR_SHIM_CNI_SERVICES"] = ""
    env["BVISOR_SHIM_CNI_DNS"] = ""
    env["BVISOR_SHIM_OVERLAY"] = "root:memory,size=8M" if args.private_writes else ""
    env["BVISOR_SHIM_NETLINK"] = "all" if args.relay else "none"
    env.pop("BVISOR_SHIM_CGROUP_ROOT", None)
    if args.cgroup_root:
        env["BVISOR_SHIM_CGROUP_ROOT"] = str(args.cgroup_root.resolve(strict=True))
    if args.bin_dir:
        env["PATH"] = f"{args.bin_dir.resolve()}:{env['PATH']}"
    # All children, including double-forked shims, die on namespace teardown.
    # The optional image test needs mounts for unpack and ctr's user
    # lookup only inside this disposable namespace. The task daemon and
    # its shim always start without inherited or ambient capabilities.
    caps = "-all,+sys_admin" if args.image else "-all"
    if args.image == "overlayfs":
        # Needed for the unpack daemon and ctr to mount the overlay here.
        caps += ",+dac_override"
    setup = ('mount -t tmpfs -o nosuid,nodev,mode=755,size=2m tmpfs /run\n'
             f'exec setpriv --ambient-caps={caps} --inh-caps={caps} "$@"')
    with tempfile.TemporaryDirectory(prefix="rbcd-", dir="/var/tmp") as tmp:
        try:
            subprocess.run(["unshare", "--map-current-user", "--keep-caps", "--mount",
                            "--propagation", "private", "--pid", "--fork", "--kill-child",
                            "--mount-proc", "--net", "bash", "-euc", setup, "bvisor-test",
                            sys.executable, Path(__file__).resolve(), "_inside", args.runtime.resolve(),
                            args.image or ""],
                           env=env, cwd=tmp, timeout=80, check=True)
        except Exception:
            for name in ["service.log", "events.txt"]:
                path = Path(tmp) / name
                if path.exists():
                    print(path.read_text()[-2600:], file=sys.stderr)
            raise


if __name__ == "__main__":
    if sys.argv[1:2] == ["_inside"]:
        exercise(Path(sys.argv[2]), sys.argv[3])
    else:
        main()
