"""Run a CRI pod on a disposable rootless containerd and a dedicated cgroup v2 subtree."""
import argparse
import concurrent.futures
import contextlib
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import tempfile

from benchmark import bundle_at, install_binary
from containerd import daemon, eventually, local_image, stop


def cri(*args, stdin=None):
    command = ["crictl", "--config", "cli.yaml", *args]
    job = subprocess.run(command, input=stdin, capture_output=True, text=True, timeout=25)
    assert job.returncode == 0, (command, job.stderr, job.stdout)
    return job.stdout.strip()


# Exercise a destination permitted by the relay inside a disconnected
# test namespace. This address is assigned locally by the PTP plugin.
GATEWAY = "11.45.0.1"
POD_IP = "11.45.0.2"
FORWARDED = 18080
UNLISTED = 18081
PUBLISHED = 18082
INGRESS = "io.run-bvisor.cni.ingress"
INGRESS6 = "io.run-bvisor.cni.ingress6"
SERVICES = "io.run-bvisor.cni.services"
SERVICE_TCP, SERVICE_UDP = 18343, 18344
RESOLVER = "10.77.0.53"
OTHER = "10.77.0.54"
POD_V6 = "fd77:1::2"
RESOLVER_V6 = "fd77:2::53"
OTHER_V6 = "fd77:2::54"


def service_list(dual, daemon=False):
    host = f"[{OTHER_V6}]" if dual else OTHER
    requested = f"tcp://{host}:{SERVICE_TCP},udp://{host}:{SERVICE_UDP}"
    return requested + (f",udp://{host}:{SERVICE_TCP}" if daemon else "")


def setup(runtime, snapshotter, cni, dual):
    root = Path.cwd()
    assert os.getpid() == 1 and not Path("/proc/2").exists()
    Path("containerd-shim-bvisor-v1").symlink_to(runtime)
    os.environ.update(XDG_RUNTIME_DIR=str(root), PATH=f"{root}:{os.environ['PATH']}",
                      CONTAINERD_ADDRESS=str(root / "cd.sock"), CONTAINERD_NAMESPACE="k8s.io")
    # No system CNI or CDI configuration, registry, or host streaming endpoint.
    for directory in ("cni", "logs"):
        Path(directory).mkdir()
    if cni:
        assert socket.if_nameindex() == [(1, "lo")]
        Path("plugins").symlink_to(cni)
        ipam = dict(type="static", addresses=[dict(address=POD_IP + "/24", gateway=GATEWAY)],
                    routes=[dict(dst="0.0.0.0/0")])
        if dual:
            ipam["addresses"].append(dict(address=POD_V6 + "/64", gateway="fd77:1::1"))
            ipam["routes"].append(dict(dst="::/0"))
        config = dict(name="rbpod", cniVersion="1.0.0", plugins=[dict(type="ptp", ipam=ipam)])
        Path("cni/10-pod.conflist").write_text(json.dumps(config))
    else:
        Path("plugins").mkdir()
    Path("cli.yaml").write_text(f"runtime-endpoint: unix://{root}/cd.sock\n"
                                f"image-endpoint: unix://{root}/cd.sock\ntimeout: 15\n")
    Path("service.toml").write_text(f"""version = 3
root = '{root}/root'
state = '{root}/state'
temp = '{root}/temp'
disabled_plugins = ['io.containerd.nri.v1.nri']
[grpc]
address = '{root}/cd.sock'
uid = {os.getuid()}
gid = {os.getgid()}
[ttrpc]
address = '{root}/events.sock'
uid = {os.getuid()}
gid = {os.getgid()}
[plugins.'io.containerd.cri.v1.images']
snapshotter = '{snapshotter}'
[plugins.'io.containerd.cri.v1.images'.pinned_images]
sandbox = 'local.invalid/run-bvisor/smoke:test'
[plugins.'io.containerd.cri.v1.runtime']
disable_apparmor = true
restrict_oom_score_adj = true
disable_hugetlb_controller = true
enable_cdi = false
netns_mounts_under_state_dir = true
[plugins.'io.containerd.cri.v1.runtime'.cni]
conf_dir = '{root}/cni'
bin_dirs = ['{root}/plugins']
[plugins.'io.containerd.cri.v1.runtime'.containerd]
default_runtime_name = 'bvisor'
[plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.bvisor]
runtime_type = 'io.containerd.bvisor.v1'
pod_annotations = ['{INGRESS}', '{INGRESS6}', '{SERVICES}']
sandboxer = 'podsandbox'
[plugins.'io.containerd.grpc.v1.cri']
stream_server_address = '127.0.0.1'
stream_server_port = '0'
""")
    base = root / "os"
    bundle_at(base, ["/bin/true"])
    fs = base / "rootfs"
    if cni:
        install_binary(fs, "/bin/bash")
        install_binary(fs, "/usr/bin/socat")
        install_binary(fs, "/usr/bin/getent")
    (fs / "run").mkdir()
    (fs / "etc").mkdir()
    (fs / "etc/passwd").write_text("root:x:0:0:root:/:/bin/sh\n")
    (fs / "etc/group").write_text("root:x:0:\n")
    for name in ("hostname", "hosts", "resolv.conf"):
        (fs / "etc" / name).touch()
    # Use a sleeping task as the sandbox process in the same layered image.
    return local_image(fs, snapshotter, ["/bin/sleep", "120"])


def check_relay(task):
    with socket.socket() as server:
        server.bind((GATEWAY, 0))
        server.listen(1)
        server.settimeout(5)
        port = server.getsockname()[1]
        cri("exec", "--sync", task, "/bin/bash", "-ec", f"echo relayed >/dev/tcp/{GATEWAY}/{port}")
        conn, peer = server.accept()
        with conn:
            conn.settimeout(3)
            assert peer[0] == POD_IP, peer
            with conn.makefile("rb") as stream:
                assert stream.readline(32) == b"relayed\n"


def check_dns(task, dual):
    # One ordinary lookup, then one truncated answer forcing glibc to
    # retry the same question over TCP in the private CNI namespace.
    family = socket.AF_INET6 if dual else socket.AF_INET
    resolver = RESOLVER_V6 if dual else RESOLVER
    excluded = OTHER_V6 if dual else OTHER
    source = POD_V6 if dual else POD_IP
    question = b"\x05guest\x07example\x04test\0\0\x01\0\x01"
    answer = b"\xc0\x0c\0\x01\0\x01\0\0\0\x1e\0\x04" + socket.inet_aton(POD_IP)

    def response(query, truncated=False):
        assert query[4:6] == b"\0\x01" and query[12:].startswith(question), query
        flags = b"\x83\x80\0\x01\0\0" if truncated else b"\x81\x80\0\x01\0\x01"
        return query[:2] + flags + bytes(4) + question + (b"" if truncated else answer)

    def serve(udp, tcp):
        for truncated in (False, True):
            query, peer = udp.recvfrom(4096)
            assert peer[0] == source, peer
            udp.sendto(response(query, truncated), peer)
        conn, peer = tcp.accept()
        with conn:
            assert peer[0] == source, peer
            conn.settimeout(4)
            with conn.makefile("rb") as stream:
                size = int.from_bytes(stream.read(2), "big")
                reply = response(stream.read(size))
                conn.sendall(len(reply).to_bytes(2, "big") + reply)

    with socket.socket(family, socket.SOCK_DGRAM) as udp, socket.socket(family) as tcp:
        tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        for sock in (udp, tcp):
            sock.settimeout(6)
            sock.bind((resolver, 53))
        tcp.listen()
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            check = pool.submit(serve, udp, tcp)
            for _ in range(2):
                output = cri("exec", "--sync", task, "/usr/bin/getent", "-s", "dns", "ahostsv4", "guest.example.test.")
                assert output and {line.split()[0] for line in output.splitlines()} == {POD_IP}, output
            check.result()
    with socket.socket(family, socket.SOCK_DGRAM) as other, socket.socket(family) as port:
        other.bind((excluded, 53))
        port.bind((resolver, 0))
        port.listen()
        blocked = port.getsockname()[1]
        cri("exec", "--sync", task, "/bin/bash", "-ec",
            f"echo unlisted >/dev/udp/{excluded}/53; if echo other >/dev/tcp/{resolver}/{blocked}; then exit 1; fi")
        assert not select.select([other, port], [], [], 0.05)[0]


def check_services(task, dual):
    family = socket.AF_INET6 if dual else socket.AF_INET
    service = OTHER_V6 if dual else OTHER
    source = POD_V6 if dual else POD_IP
    resolver = RESOLVER_V6 if dual else RESOLVER

    def serve(tcp, udp):
        conn, peer = tcp.accept()
        with conn:
            assert peer[0] == source, peer
            conn.settimeout(5)
            with conn.makefile("rb") as stream:
                assert stream.readline(32) == b"stream\n"
                conn.sendall(b"connected\n")
        message, peer = udp.recvfrom(128)
        assert message == b"packet\n" and peer[0] == source, (message, peer)
        udp.sendto(b"y", peer)

    with contextlib.ExitStack() as stack:
        def listener(host, port, kind):
            sock = stack.enter_context(socket.socket(family, kind))
            sock.settimeout(6)
            if kind == socket.SOCK_STREAM:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((host, port))
            if kind == socket.SOCK_STREAM:
                sock.listen()
            return sock

        tcp = listener(service, SERVICE_TCP, socket.SOCK_STREAM)
        udp = listener(service, SERVICE_UDP, socket.SOCK_DGRAM)
        # UDP to the TCP port was in the daemon list only. TCP to the
        # UDP port was named only in the guest's own environment.
        unrequested = listener(service, SERVICE_TCP, socket.SOCK_DGRAM)
        forbidden = listener(service, SERVICE_UDP, socket.SOCK_STREAM)
        other = listener(resolver, SERVICE_UDP, socket.SOCK_DGRAM)
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            check = pool.submit(serve, tcp, udp)
            output = cri("exec", "--sync", task, "/bin/bash", "-ec", f"""
exec 3<>/dev/tcp/{service}/{SERVICE_TCP}
echo stream >&3
read -rt 4 reply <&3
test "$reply" = connected
exec 4<>/dev/udp/{service}/{SERVICE_UDP}
echo packet >&4
read -rt 4 -n 1 reply <&4
test "$reply" = y
echo denied >/dev/udp/{service}/{SERVICE_TCP}
echo denied >/dev/udp/{resolver}/{SERVICE_UDP}
if echo denied >/dev/tcp/{service}/{SERVICE_UDP}; then exit 1; fi
echo ok
""")
            # crictl appends stderr from the expected refusal to stdout.
            assert "ok" in output.splitlines() and "Connection refused" in output, output
            check.result()
        assert not select.select([unrequested, forbidden, other], [], [], 0.05)[0]


def tcp_listeners(ipv6=False):
    table = Path("/proc/net/tcp6" if ipv6 else "/proc/net/tcp")
    if ipv6 and not table.exists():
        return set()
    return {(addr, int(port, 16)) for row in table.read_text().splitlines()[1:]
            if row.split()[3] == "0A" for addr, port in [row.split()[1].split(":")]}


def check_forward(owner, ingress, dual):
    # The daemon has no listener. The guest cannot enable other ports
    # through its own environment, even if allowed on the daemon.
    local = "0100007F"
    primary = socket.inet_aton(POD_IP)[::-1].hex().upper()
    wanted = {(local, FORWARDED)}
    wanted6 = set()
    if ingress:
        wanted.update(((primary, PUBLISHED), (primary, FORWARDED)))
        if dual:
            raw = socket.inet_pton(socket.AF_INET6, POD_V6)
            primary6 = "".join(raw[i:i+4][::-1].hex().upper() for i in range(0, 16, 4))
            wanted6.update(((primary6, PUBLISHED), (primary6, FORWARDED)))
    assert not wanted & tcp_listeners()
    assert not wanted6 & tcp_listeners(True)
    netns, = Path("state/io.containerd.grpc.v1.cri/netns").glob("cni-*")
    with open("/proc/self/ns/net", "rb") as original, netns.open("rb") as pod:
        os.setns(pod.fileno(), os.CLONE_NEWNET)
        try:
            assert tcp_listeners() == wanted
            assert tcp_listeners(True) == wanted6
        finally:
            os.setns(original.fileno(), os.CLONE_NEWNET)
    for family, host in [(socket.AF_INET, POD_IP), (socket.AF_INET6, POD_V6)][:2 if dual else 1]:
        for port in ([UNLISTED] if ingress else [UNLISTED, PUBLISHED, FORWARDED]):
            with socket.socket(family) as conn:
                conn.settimeout(3)
                assert conn.connect_ex((host, port)) != 0
        if not ingress:
            continue
        # The mapped address must reach eth0-only services, and must
        # never turn the guest's localhost listener into a pod service.
        with socket.create_connection((host, PUBLISHED), timeout=4) as conn:
            data = bytes(range(256)) * 521
            conn.sendall(data)
            with conn.makefile("rb") as stream:
                assert stream.read(len(data)) == data
        with socket.create_connection((host, FORWARDED), timeout=4) as conn:
            with contextlib.suppress(ConnectionResetError, BrokenPipeError):
                conn.sendall(b"private")
                assert conn.recv(7) == b""
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    command = ["crictl", "--config", "cli.yaml", "port-forward", owner, f"{port}:{FORWARDED}"]
    forward = subprocess.Popen(command, stdin=subprocess.DEVNULL)
    try:
        eventually(lambda: forward.poll() is not None or (local, port) in tcp_listeners())
        assert forward.poll() is None
        with socket.create_connection(("127.0.0.1", port), timeout=6) as conn:
            data = bytes(range(256)) * 521
            conn.sendall(data)
            with conn.makefile("rb") as stream:
                assert stream.read(len(data)) == data
    finally:
        stop(forward)


def check_attach(task, shared):
    # Containerd starts its stdin copier before adding the stdout
    # subscriber. Synchronize with the reader in the running pod, then
    # verify both directions while the stream is still open.
    command = ["crictl", "--config", "cli.yaml", "attach", "-i", task]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as client:
        try:
            client.stdin.write(b"ready\n")
            client.stdin.flush()
            marker = shared / "attached"
            eventually(lambda: client.poll() is not None or (marker.exists() and marker.read_bytes() == b"ready\n"))
            assert client.poll() is None, client.stderr.read()
            client.stdin.write(b"attached\n")
            client.stdin.flush()
            assert select.select([client.stdout], [], [], 6)[0], cri("logs", task)
            echoed = os.read(client.stdout.fileno(), 4096)
            out, err = client.communicate(timeout=10)
            assert client.returncode == 0 and echoed + out == b"attached\n", (echoed, out, err, cri("logs", task))
        finally:
            stop(client)
    eventually(lambda: cri("logs", task) == "from-image\nattached")


def exercise(runtime, snapshotter, cni, dual, ingress):
    image = setup(runtime, snapshotter, cni, dual)
    resolver = RESOLVER_V6 if dual else RESOLVER
    private_writes = bool(os.environ["BVISOR_SHIM_OVERLAY"])
    group = Path(os.environ["BVISOR_SHIM_CGROUP_ROOT"])
    relative = "/" + str(group.relative_to("/sys/fs/cgroup"))
    # Without plugins, NODE tells containerd to skip CNI.
    # The shim still creates a distinct loopback-only network for the pod.
    ns = dict(network=0 if cni else 2, ipc=0, pid=1)
    pod = dict(metadata=dict(name="demo", namespace="testing", uid="demo-1", attempt=1),
               log_directory=str(Path("logs").resolve()), hostname="rbpod",
               dns_config=dict(servers=[resolver if cni else "127.0.0.1"]),
               linux=dict(cgroup_parent=relative, security_context=dict(namespace_options=ns)))
    settings = {"kernel.shm_rmid_forced": "1", "kernel.msgmni": "4", "kernel.msgmnb": "4096",
                "kernel.msgmax": "2048", "kernel.sem": "16\t64\t8\t4",
                "kernel.shmmax": "16777216", "kernel.shmall": "4096", "kernel.shmmni": "256",
                "fs.mqueue.queues_max": "16", "fs.mqueue.msg_max": "4", "fs.mqueue.msg_default": "2",
                "fs.mqueue.msgsize_max": "2048", "fs.mqueue.msgsize_default": "1024",
                "net.ipv4.tcp_keepalive_intvl": "39", "net.ipv4.tcp_keepalive_probes": "6",
                "net.ipv4.tcp_fin_timeout": "35", "net.ipv4.ip_local_reserved_ports": "45990-45992"}
    pod["linux"]["sysctls"] = settings
    paths = ["/proc/sys/" + key.replace(".", "/") for key in settings]
    initial = [Path(path).read_bytes() for path in paths]
    if cni:
        pod["annotations"] = {SERVICES: service_list(dual)}
    if ingress:
        pod["annotations"][INGRESS] = f"{PUBLISHED},{FORWARDED}"
        if dual:
            pod["annotations"][INGRESS6] = f"{PUBLISHED},{FORWARDED}"
    Path("pod.json").write_text(json.dumps(pod))

    def start(sandbox, name, command, interactive=False):
        member = dict(metadata=dict(name=name, attempt=1), image=dict(image=image), log_path=name + ".log",
                      envs=[dict(key="BVISOR_SHIM_CNI_FORWARD", value=str(UNLISTED)),
                            dict(key="BVISOR_SHIM_CNI_INGRESS", value=str(UNLISTED)),
                            dict(key="BVISOR_SHIM_CNI_INGRESS6", value=str(UNLISTED)),
                            dict(key="BVISOR_SHIM_CNI_SERVICES",
                                 value=service_list(dual).split(",")[1].replace("udp://", "tcp://")),
                            dict(key="BVISOR_SHIM_CNI_DNS", value=OTHER_V6 if dual else OTHER)],
                      stdin=interactive, stdin_once=interactive,
                      command=["/bin/sh", "-ec", command],
                      linux=dict(security_context=dict(namespace_options=ns,
                                                       readonly_rootfs=not (private_writes and name == "writer"))))
        if ingress and name == "writer":
            # The generated spec otherwise denies all devices. The shell
            # opens /dev/null for the second listener's background job.
            member["devices"] = [dict(host_path="/dev/null", container_path="/dev/null", permissions="rw")]
        Path("member.json").write_text(json.dumps(member))
        task = cri("create", sandbox, "member.json", "pod.json")
        assert cri("start", task) == task
        return task

    def stat(kind, ident):
        row, = json.loads(cri(kind, "-o", "json", ident))["stats"]
        assert row["attributes"]["id"] == ident
        return row

    with daemon(unpack=True):
        rejected = []
        if cni:
            rejected.append(({SERVICES: service_list(dual).replace("udp://", "tcp://")}, "CNI service"))
        if ingress:
            rejected.append(({INGRESS: "18089"}, "CNI ingress port"))
            # The daemon allows this port over IPv4 only.
            rejected.append(({INGRESS6: "18083"}, "CNI ingress port"))
        for index, (annotations, label) in enumerate(rejected):
            denied = dict(pod, metadata=dict(pod["metadata"], name="denied", uid=f"denied-{index}"),
                          annotations=annotations)
            Path("denied.json").write_text(json.dumps(denied))
            result = subprocess.run(["crictl", "--config", "cli.yaml", "runp", "--runtime", "bvisor", "denied.json"],
                                    capture_output=True, text=True, timeout=25)
            assert result.returncode != 0 and f"{label} is not allowed" in result.stderr, result.stderr
            assert not cri("pods", "-q")
            eventually(lambda: not list(Path("state/io.containerd.grpc.v1.cri/netns").glob("cni-*")))
        owner = cri("runp", "--runtime", "bvisor", "pod.json")
        details = json.loads(cri("inspectp", owner))
        pid = details["info"]["pid"]
        if cni:
            assert details["status"]["network"]["ip"] == POD_IP
        if dual:
            assert details["status"]["network"]["additionalIps"] == [{"ip": POD_V6}]
        assert os.readlink(f"/proc/{pid}/ns/net") != os.readlink("/proc/self/ns/net")
        service = (f"exec /usr/bin/socat TCP4-LISTEN:{FORWARDED},bind=127.0.0.1,reuseaddr,fork EXEC:/bin/cat"
                   if cni else "exec sleep 75")
        if ingress:
            service = f"/usr/bin/socat TCP4-LISTEN:{PUBLISHED},bind=192.0.2.2,reuseaddr,fork EXEC:/bin/cat & " + service
            if dual:
                service = (f"/usr/bin/socat TCP6-LISTEN:{PUBLISHED},bind=[2001:db8::2],ipv6only,reuseaddr,fork "
                           f"EXEC:/bin/cat & /usr/bin/socat TCP6-LISTEN:{FORWARDED},bind=[::1],ipv6only,"
                           "reuseaddr,fork EXEC:/bin/cat & " + service)
        first = start(owner, "writer", "cat /revision >/dev/shm/test; uname -r; " + service)
        if ingress:
            eventually(lambda: f"020200C0:{PUBLISHED:04X}" in cri("exec", "--sync", first, "/bin/cat", "/proc/net/tcp"))
            if dual:
                def ready6():
                    table = cri("exec", "--sync", first, "/bin/cat", "/proc/net/tcp6")
                    return f"02000000:{PUBLISHED:04X}" in table and f"01000000:{FORWARDED:04X}" in table
                eventually(ready6)
        assert cri("exec", "--sync", first, "/bin/cat", "/etc/hostname") == "rbpod"
        if private_writes:
            snapshots = Path(f"root/io.containerd.snapshotter.v1.{snapshotter}/snapshots")
            prefix = "*/fs/" if snapshotter == "overlayfs" else "*/"

            def revisions():
                return {p: p.read_text() for p in snapshots.glob(prefix + "revision")}

            before = revisions()
            assert "from-image\n" in before.values(), before
            cri("exec", "--sync", first, "/bin/sh", "-ec",
                "echo local >/revision; echo private >/etc/hostname; echo new >/fresh")
            assert cri("exec", "--sync", first, "/bin/cat", "/etc/hostname") == "private"
            original = Path("root/io.containerd.grpc.v1.cri/sandboxes") / owner / "hostname"
            assert original.read_text().strip() == "rbpod"
            assert revisions() == before
            assert not list(snapshots.glob(prefix + "fresh"))
        eventually(lambda: cri("logs", first) == "6.1.0-run-bvisor")
        assert cri("exec", "-q", first, "/bin/uname", "-n") == "rbpod"
        assert cri("exec", "-q", "-i", first, "/bin/cat", stdin="streamed\n") == "streamed"
        if cni:
            check_relay(first)
            check_forward(owner, ingress, dual)
            check_dns(first, dual)
            check_services(first, dual)
        second = start(owner, "reader", 'cat /dev/shm/test; read -r prompt; test "$prompt" = ready; '
                       'echo ready >/dev/shm/attached; exec cat', interactive=True)
        if ingress:
            cri("exec", "--sync", second, "/bin/sh", "-ec", "if cat /dev/null; then exit 1; fi")
        assert cri("exec", "--sync", second, "/bin/uname", "-n") == "rbpod"
        assert cri("exec", "--sync", second, "/bin/cat", "/etc/hostname", "/revision") == "rbpod\nfrom-image"
        eventually(lambda: cri("logs", second) == "from-image")
        shared = Path("state/io.containerd.grpc.v1.cri/sandboxes") / owner / "shm"
        isolated = bool(os.environ["BVISOR_SHIM_PROXY"]) or private_writes
        if isolated:
            assert not any(shared.iterdir())
        else:
            assert (shared / "test").read_bytes() == b"from-image\n"
        owner_memory = Path(f"/proc/{pid}/root/dev/shm")
        assert (owner_memory / "test").read_bytes() == b"from-image\n"
        assert os.statvfs(owner_memory).f_flag & os.ST_RDONLY
        assert {p.name for p in group.iterdir() if p.is_dir()} == {first, second, owner}
        for ident in (first, second):
            values = cri("exec", "--sync", ident, "/bin/cat", *paths)
            assert values.splitlines() == list(settings.values()), values
            assert [Path(path).read_bytes() for path in paths] == initial
            task = json.loads(cri("inspect", ident))["info"]["pid"]
            memory = Path(f"/proc/{task}/root/dev/shm")
            assert os.path.samefile(memory, owner_memory)
            assert os.path.samefile(memory, shared) != isolated
            flags = os.statvfs(memory).f_flag
            assert not flags & os.ST_RDONLY
            assert all(flags & flag for flag in (os.ST_NOSUID, os.ST_NOEXEC, os.ST_NODEV))
            for kind in ("net", "uts", "ipc", "user", "pid", "mnt"):
                same = os.readlink(f"/proc/{pid}/ns/{kind}") == os.readlink(f"/proc/{task}/ns/{kind}")
                assert same == (kind not in ("pid", "mnt")), kind
            assert int(stat("stats", ident)["memory"]["usageBytes"]["value"]) > 0
        metrics = stat("statsp", owner)["linux"]
        assert {c["attributes"]["id"] for c in metrics["containers"]} == {first, second}
        assert int(metrics["process"]["processCount"]["value"]) >= 2
        assert int(metrics["cpu"]["usageCoreNanoSeconds"]["value"]) > 0
        assert int(metrics["memory"]["usageBytes"]["value"]) > 0
        cri("update", "--memory", "67108864", second)
        assert (group / second / "memory.max").read_text().strip() == "67108864"
    with daemon(unpack=True):
        assert json.loads(cri("inspectp", owner))["info"]["pid"] == pid
        assert cri("exec", "--sync", second, "/bin/cat", *paths).splitlines() == list(settings.values())
        if cni:
            check_relay(second)
            check_forward(owner, ingress, dual)
            check_dns(second, dual)
            check_services(second, dual)
        assert cri("exec", "--sync", first, "/bin/cat", "/dev/shm/test") == "from-image"
        if private_writes:
            assert cri("exec", "--sync", first, "/bin/cat", "/revision", "/fresh") == "local\nnew"
        assert cri("exec", "-q", second, "/bin/cat", "/dev/shm/test") == "from-image"
        check_attach(second, owner_memory)
        for task in (first, second):
            cri("stop", "--timeout=1", task)
            eventually(lambda: json.loads(cri("inspect", task))["status"]["state"] == "CONTAINER_EXITED")
            cri("rm", task)
        cri("stopp", owner)
        cri("rmp", owner)
        assert not cri("pods", "-q") and not cri("ps", "-a", "-q")
        eventually(lambda: not any(p.is_dir() for p in group.iterdir()))
        if cni:
            assert not list(Path("state/io.containerd.grpc.v1.cri/netns").glob("cni-*"))
            print(f"CNI passed pod address, isolated TCP relay, port forwarding, UDP/TCP DNS via {resolver}, "
                  f"private TCP/UDP services, ingress={ingress}, restart and teardown")
    print(f"CRI {snapshotter} passed two tasks, sysctls, shared IPC, logs, exec, stats, update, restart and cleanup")


@contextlib.contextmanager
def pod_group(parent):
    # The caller explicitly delegates the parent. Change subtree_control
    # only on the newly created, empty test group.
    group = Path(tempfile.mkdtemp(prefix="rb-pod-", dir=parent))
    try:
        (group / "cgroup.subtree_control").write_text("+cpu +memory +pids\n")
        yield group
    finally:
        # On a failed test the namespace may have exited before its shims
        # could remove the empty leaves. Never kill or relocate other tasks.
        for child in group.iterdir():
            if child.is_dir():
                child.rmdir()
        group.rmdir()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, default=Path("./runb"))
    parser.add_argument("--bin-dir", type=Path, help="directory containing containerd and ctr")
    parser.add_argument("--crictl-dir", type=Path, help="directory containing crictl")
    parser.add_argument("--cni-dir", type=Path, help="directory containing loopback, ptp and static CNI plugins")
    parser.add_argument("--dual-stack", action="store_true", help="also assign IPv6 and test a ULA resolver")
    parser.add_argument("--ingress", action="store_true", help="test annotation-selected pod IP listeners")
    parser.add_argument("--platform", choices=["auto", "notify", "ptrace", "systrap"], default="auto")
    parser.add_argument("--proxy", choices=["shared", "exclusive"], default="")
    parser.add_argument("--private-writes", action="store_true", help="private writable image and generated files")
    parser.add_argument("--snapshotter", choices=["native", "overlayfs"], default="native")
    parser.add_argument("--cgroup-root", type=Path, required=True, help="delegated CPU, memory and PID parent")
    args = parser.parse_args()
    if (args.dual_stack or args.ingress) and not args.cni_dir:
        parser.error("--dual-stack and --ingress require --cni-dir")
    parent = args.cgroup_root.resolve(strict=True)
    if not parent.is_relative_to("/sys/fs/cgroup") or not (parent / "cgroup.controllers").is_file():
        parser.error("expected a delegated directory under /sys/fs/cgroup")
    if os.getuid() == 0:
        parser.error("run this rootless test as a non-root user")
    env = dict(os.environ, BVISOR_SHIM_SANDBOXES="true", BVISOR_SHIM_NETWORK="none",
               BVISOR_SHIM_PLATFORM=args.platform, BVISOR_SHIM_PROXY=args.proxy, BVISOR_SHIM_NETLINK="none")
    env["BVISOR_SHIM_CNI_FORWARD"] = str(FORWARDED) if args.cni_dir else ""
    env["BVISOR_SHIM_CNI_INGRESS"] = f"{FORWARDED},{PUBLISHED},{UNLISTED},18083" if args.cni_dir else ""
    env["BVISOR_SHIM_CNI_INGRESS6"] = f"{FORWARDED},{PUBLISHED},{UNLISTED}" if args.dual_stack else ""
    env["BVISOR_SHIM_CNI_DNS"] = RESOLVER if args.cni_dir else ""
    env["BVISOR_SHIM_CNI_SERVICES"] = service_list(args.dual_stack, daemon=True) if args.cni_dir else ""
    env["BVISOR_SHIM_OVERLAY"] = "all:memory,size=8M" if args.private_writes else ""
    for directory in (args.bin_dir, args.crictl_dir):
        if directory:
            env["PATH"] = f"{directory.resolve()}:{env['PATH']}"
    # CRI needs to mount the pod's private /dev/shm, including after
    # daemon restart. These caps apply inside the new user namespace.
    caps = "-all,+sys_admin" + (",+dac_override" if args.snapshotter == "overlayfs" else "")
    cache = ""
    if args.cni_dir:
        caps += ",+net_admin,+net_raw,+net_bind_service"
        env["BVISOR_SHIM_NETWORK"] = "cni"
        # libcni writes its cache at /var/lib/cni. Keep every mount and
        # forwarding setting local to the disposable namespaces.
        cache = 'mount -t tmpfs -o nosuid,nodev,mode=755,size=5m tmpfs /var/lib\nmkdir /var/lib/cni\n'
        cache += f'ip addr add {RESOLVER}/32 dev lo\nip addr add {OTHER}/32 dev lo\n'
        if args.dual_stack:
            env["BVISOR_SHIM_CNI_DNS"] += "," + RESOLVER_V6
            cache += f'ip -6 addr add {RESOLVER_V6}/128 dev lo nodad\nip -6 addr add {OTHER_V6}/128 dev lo nodad\n'
    script = ('mount -t tmpfs -o nosuid,nodev,mode=755,size=24m tmpfs /run\n'
              f'{cache}ip link set lo up\n'
              f'exec setpriv --ambient-caps={caps} --inh-caps={caps} "$@"')
    with tempfile.TemporaryDirectory(prefix="rbcri-", dir="/var/tmp") as tmp, pod_group(parent) as group:
        env["BVISOR_SHIM_CGROUP_ROOT"] = str(group)
        try:
            subprocess.run(["unshare", "--map-current-user", "--keep-caps", "--mount",
                            "--propagation", "private", "--pid", "--fork", "--kill-child",
                            "--mount-proc", "--net", "bash", "-euc", script, "run-bvisor-cri",
                            sys.executable, Path(__file__).resolve(), "_inside", args.runtime.resolve(),
                            args.snapshotter, args.cni_dir.resolve() if args.cni_dir else "",
                            "dual" if args.dual_stack else "single", "ingress" if args.ingress else "private"],
                           env=env, cwd=tmp, timeout=90, check=True)
        except Exception:
            log = Path(tmp) / "service.log"
            if log.exists():
                print(log.read_text()[-2400:], file=sys.stderr)
            raise


if __name__ == "__main__":
    if sys.argv[1:2] == ["_inside"]:
        exercise(Path(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5] == "dual", sys.argv[6] == "ingress")
    else:
        main()
