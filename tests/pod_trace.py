"""Run a pod-init trace receiver against the same local bundle and trace config."""
import argparse
import contextlib
import json
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import time

from benchmark import bundle_at
from shim_cases import message, parse


def config(endpoint):
    points = [{"name": event, "context_fields": ["container_id", "thread_id", "time"]}
              for event in ("container/start", "sentry/task_exit")]
    return {"trace_session": {"name": "Default", "points": points,
                              "sinks": [{"name": "remote", "config": {"endpoint": str(endpoint)}}]}}


def listen(path):
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    listener.settimeout(5)
    listener.bind(str(path))
    listener.listen(2)
    return listener


def handshake(server, response=b"\x08\x01"):
    peer, _ = server.accept()
    try:
        peer.settimeout(4)
        assert message(peer.recv(1024)) == {1: 1}
        peer.sendall(response)
        return peer
    except BaseException:
        peer.close()
        raise


def event(peer, kind, ident):
    packet = peer.recv(65536)
    assert len(packet) >= 8, packet
    header = struct.unpack_from("<HHI", packet)
    assert header == (8, kind, 0), header
    fields = list(parse(packet[8:]))
    context = message(dict(fields)[1])
    assert context[6] == ident.encode(), context
    assert abs(context[1] - time.time_ns()) < 30_000_000_000, context
    return fields, context


def check_start(peer, ident, argv):
    fields, ctx = event(peer, 1, ident)
    assert dict(fields)[2] == ident.encode(), fields
    assert dict(fields)[3] == b"/", fields
    assert [v for key, v in fields if key == 4] == [arg.encode() for arg in argv], fields
    assert 5 not in dict(fields), "unexpected environment"
    return ctx


def check_exit(peer, ident, status):
    fields, ctx = event(peer, 5, ident)
    assert dict(fields).get(2, 0) == status, fields
    assert ctx[2] == 1, ctx


def run(runtime, count):
    with tempfile.TemporaryDirectory(prefix="pod-trace-") as tmp:
        root = Path(tmp)
        argv = ["/bin/sh", "-c", "printf hello; exit 7"]
        bundle_at(root, argv)
        path, cfg = root / "events", root / "init.json"
        spec = config(path)
        paths = [path] + [root / f"events-{i}" for i in range(1, count)]
        for extra in paths[1:]:
            spec["trace_session"]["sinks"].append({"name": "remote", "config": {"endpoint": str(extra)}})
        spec["trace_session"]["points"].append({
            "name": "syscall/write/enter", "context_fields": ["container_id", "thread_id", "time"]})
        cfg.write_text(json.dumps(spec))
        cmd = [runtime, "--rootless", "--network=none", "--ignore-cgroups",
               "--root", str(root / "state"), "--pod-init-config", str(cfg),
               "run", "--bundle", str(root), "pod"]
        with contextlib.ExitStack() as stack:
            servers = [stack.enter_context(listen(p)) for p in paths]
            proc = stack.enter_context(subprocess.Popen(cmd, stdout=subprocess.DEVNULL))
            try:
                peers = [stack.enter_context(handshake(s)) for s in servers]
                for peer in peers:
                    check_start(peer, "pod", argv)
                    fields, context = event(peer, 34, "pod")
                    assert context[2] == 1, context
                    write = dict(fields)
                    assert (write[3], write[4], write[6]) == (1, 1, 5), write
                    assert 5 not in write and 8 not in write, write
                    check_exit(peer, "pod", 7 << 8)
                rc = proc.wait(timeout=5)
                assert rc == 7, rc
            finally:
                if proc.poll() is None:
                    proc.kill()
        print(runtime, "startup trace passed for", count, "receivers")


EXTRA_POINTS = (
    ("pipe", 22, 17, {}),
    ("pipe2", 293, 17, {4: 0x80800}),
    ("dup", 32, 19, {4: 1}),
    ("dup2", 33, 19, {4: 1, 5: 69}),
    ("dup3", 292, 19, {4: 1, 5: 70, 7: 0x80000}),
    ("eventfd", 284, 22, {4: 47}),
    ("eventfd2", 290, 22, {4: 55, 5: 0x80001}),
    ("timerfd_create", 283, 26, {4: 1, 5: 0x80800}),
    ("inotify_init", 253, 30, {}),
    ("inotify_init1", 294, 30, {4: 0x80000}),
    ("fork", 57, 29, {}),
    ("vfork", 58, 29, {}),
)

# Use the exact amd64 calls, since libc may substitute newer syscalls.
TRACE_WORKLOAD = r"""
#define _GNU_SOURCE
#include <assert.h>
#include <fcntl.h>
#include <sys/eventfd.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static void reap(pid_t pid) {
    int status;
    assert(pid > 0 && waitpid(pid, &status, 0) == pid && status == 0);
}

int main(void) {
    int io[2];
    assert(syscall(SYS_pipe, io) == 0);
    assert(syscall(SYS_pipe2, io, O_CLOEXEC | O_NONBLOCK) == 0);
    assert(syscall(SYS_dup, 1) >= 0);
    assert(syscall(SYS_dup2, 1, 69) == 69);
    assert(syscall(SYS_dup3, 1, 70, O_CLOEXEC) == 70);
    assert(syscall(SYS_eventfd, 47) >= 0);
    assert(syscall(SYS_eventfd2, 55, EFD_CLOEXEC | EFD_SEMAPHORE) >= 0);
    assert(syscall(SYS_timerfd_create, 1, O_CLOEXEC | O_NONBLOCK) >= 0);
    assert(syscall(SYS_inotify_init) >= 0);
    assert(syscall(SYS_inotify_init1, O_CLOEXEC) >= 0);
    pid_t pid = syscall(SYS_fork);
    if (pid == 0) _exit(0);
    reap(pid);
    pid = vfork();
    if (pid == 0) _exit(0);
    reap(pid);
    return 0;
}
"""


def check_extra(command):
    with tempfile.TemporaryDirectory(prefix="trace-calls-") as tmp:
        root = Path(tmp)
        bundle_at(root, ["/bin/trace-calls"])
        subprocess.run(["cc", "-O2", "-x", "c", "-", "-o", root / "rootfs/bin/trace-calls"],
                       text=True, input=TRACE_WORKLOAD, timeout=15, check=True)
        path, cfg = root / "events", root / "init.json"
        spec = config(path)
        spec["trace_session"]["points"] = [
            {"name": f"syscall/{name}/enter", "context_fields": ["container_id", "thread_id", "time"]}
            for name, *_ in EXTRA_POINTS]
        cfg.write_text(json.dumps(spec))
        cmd = command + ["--root", str(root / "state"), "--pod-init-config", str(cfg),
                         "run", "--bundle", str(root), "calls"]
        with listen(path) as server, subprocess.Popen(cmd, stdout=subprocess.DEVNULL) as proc:
            try:
                with handshake(server) as peer:
                    for name, number, tag, values in EXTRA_POINTS:
                        fields, ctx = event(peer, tag, "calls")
                        assert ctx[2] == 1, ctx
                        args = {k: v for k, v in fields if k > 1 and v != 0}
                        assert args == {3: number, **values}, (name, args)
                    assert proc.wait(timeout=5) == 0
                    assert not peer.recv(65536)
            finally:
                if proc.poll() is None:
                    proc.kill()


def check_procfs(runtime):
    with tempfile.TemporaryDirectory(prefix="trace-procfs-") as tmp:
        root = Path(tmp)
        argv = ["/bin/sleep", "30"]
        bundle_at(root, argv)
        cmd = [runtime, "--rootless", "--network=none", "--ignore-cgroups",
               "--root", str(root / "state")]
        try:
            subprocess.run(cmd + ["run", "--detach", "--bundle", str(root), "pod"],
                           check=True, timeout=10, stdout=subprocess.DEVNULL)
            for _ in range(50):
                output = subprocess.check_output(cmd + ["trace", "procfs", "pod"], timeout=5, text=True)
                if "/bin/sleep" in output:
                    break
                time.sleep(.02)
            header, blank, line = output.splitlines()
            assert (header, blank) == ("PROCFS DUMP", ""), header
            row = json.loads(line)
            assert row["exe"] == argv[0] and row["args"] == argv, row.get("args")
            assert row["root"] == "/" and row["cwd"] == "/"
            status = row["status"]
            assert (status["comm"], status["pid"], status["ppid"]) == ("sleep", 1, 0)
            ids = dict.fromkeys(("real", "effective", "saved", "filesystem"), 0)
            assert status["uid"] == status["gid"] == ids
            assert row["stat"] == {"pgid": 1, "sid": 1}
            assert row["limits"]["RLIMIT_NOFILE"]["cur"] > 0
            assert {f["number"] for f in row["fdlist"]} >= {0, 1, 2}
            assert any(m["permissions"]["Execute"] and m["address"]["Start"] < m["address"]["End"]
                       and m.get("pathname") == argv[0] for m in row["maps"]), "no executable mapping"
            print(runtime, "procfs trace passed")
        finally:
            subprocess.run(cmd + ["delete", "--force", "pod"], timeout=10, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("runtimes", nargs="+")
    for exe in parser.parse_args().runtimes:
        run(exe, 1)
        run(exe, 2)
        check_extra([exe, "--rootless", "--network=none", "--ignore-cgroups"])
        print(exe, "additional syscall traces passed")
        check_procfs(exe)
