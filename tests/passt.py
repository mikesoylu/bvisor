"""Exercise passt with a local-only IPv4 peer in a second empty network namespace."""

import argparse
import ctypes
import json
import os
from pathlib import Path
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile


# The runtime excludes private and documentation destinations. These
# addresses exist only on a veth pair in a network with no uplink.
PEER = "128.66.7.1"
LOCAL = "128.66.7.2"
PORT = 31753
GUEST = r"""
import errno, socket, sys
peer, local, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.settimeout(5)
    s.connect((peer, port))
    assert s.getsockname()[0] == "192.0.2.2"
    assert s.getsockopt(socket.IPPROTO_IP, 14) == 65520  # IP_MTU
    for size in (1, 24, 1024, 8192, 65492):
        msg = bytes([size % 255]) * size
        assert s.send(msg) == size
        assert s.recv(65536) == msg, size
    try:
        s.send(bytes(65493))
    except OSError as error:
        assert error.errno == errno.EMSGSIZE
    else:
        # Linux can fragment a local datagram under its default
        # discovery policy. The adapter must drop these fragments.
        s.settimeout(.2)
        try:
            s.recv(65536)
        except TimeoutError:
            pass
        else:
            raise AssertionError("oversize datagram echoed")
print("UDP echo passed", flush=True)
with socket.create_connection((peer, port), 4) as s:
    for i in range(16):
        data = bytes([i])*32768
        s.sendall(data)
        result = b""
        while len(result) < len(data):
            piece = s.recv(len(data)-len(result))
            assert piece
            result += piece
        assert result == data
print("TCP echo passed", flush=True)
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.sendto(b"local", (local, port))
    s.sendto(b"gateway", ("192.0.2.1", port))
"""


def ip(*args):
    subprocess.run(["ip", *args], check=True, timeout=4)


def serve(control):
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.unshare(0x40000000) != 0:
        raise OSError(ctypes.get_errno(), "new peer network")
    control.sendall(b"A")
    if control.recv(1) != b"B":
        return
    ip("link", "set", "lo", "up")
    ip("address", "add", PEER + "/30", "dev", "rb1")
    ip("link", "set", "rb1", "mtu", "65520", "up")
    with socket.socket() as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        for s in tcp, udp:
            s.bind((PEER, PORT))
        tcp.listen()
        control.sendall(b"C")
        while True:
            ready, _, _ = select.select([control, tcp, udp], [], [], 40)
            if not ready or control in ready:
                return
            if udp in ready:
                msg, peer = udp.recvfrom(65535)
                assert len(msg) <= 65492
                if msg == b"paused":
                    raise AssertionError("paused datagram reached peer")
                udp.sendto(msg, peer)
            if tcp in ready:
                conn, _ = tcp.accept()
                with conn:
                    conn.settimeout(10)
                    while data := conn.recv(65536):
                        conn.sendall(data)


def verify_capture(path):
    data = path.read_bytes()
    assert data[:4] == b"\xd4\xc3\xb2\xa1"
    at = 24
    saw_udp = False
    while at < len(data):
        size, wire = struct.unpack_from("<II", data, at + 8)
        at += 16
        packet = data[at:at + size]
        at += size
        assert size == wire == len(packet)
        if packet[0] != 0x45 or packet[9] != 17 or packet[12:16] != socket.inet_aton(PEER):
            continue
        pseudo = packet[12:20] + b"\x00\x11" + packet[24:26]
        words = pseudo + packet[20:] + b"\x00" * (size % 2)
        assert packet[26:28] != b"\0\0"
        assert sum(v for v, in struct.iter_unpack(">H", words)) % 65535 == 0
        saw_udp |= size == 65520
    assert saw_udp


def exercise(args, directory):
    state, bundle, log = directory / "state", directory / "bundle", directory / "capture"
    bundle.mkdir()
    base = ["setpriv", "--ambient-caps=-all", "--inh-caps=-all", args.runtime, "--root", state]
    flags = ["--network=sandbox", "--passt-binary", args.passt, *args.flags]
    options = ["python3", "-ISB", "-c", GUEST, PEER, LOCAL, str(PORT)]

    def call(*cmd):
        return subprocess.run([*base, *cmd], timeout=25, check=True, stdout=subprocess.PIPE, text=True).stdout

    call("spec", "-b", bundle, "--", "/bin/sleep", "90")
    path = bundle / "config.json"
    config = json.loads(path.read_text())
    config["root"]["path"] = "/"
    path.write_text(json.dumps(config))
    try:
        subprocess.run([*base, *flags, "--pause-external-networking", "--pcap-log", log,
                        "run", "-d", "-b", bundle, "net"], timeout=15, check=True,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        sup = json.loads(call("debug", "net"))["supervisor"]
        children = Path(f"/proc/{sup}/task/{sup}/children").read_text().split()
        helper, = [int(p) for p in children if Path(f"/proc/{p}/comm").read_text().strip().split(".")[0] == "passt"]
        pin = os.pidfd_open(helper)
        try:
            status = Path(f"/proc/{helper}/status").read_text().splitlines()
            for line in (f"PPid:\t{sup}", "CapEff:\t0000000000000000", "NoNewPrivs:\t1"):
                assert line in status, line
            for i in range(2):
                call("exec", "net", "python3", "-ISB", "-c",
                     f'import socket; socket.socket(2,2).sendto(b"paused",("{PEER}",{PORT}))')
                call("debug", "--pause-external-networking=false", "net")
                print(call("exec", "net", *options), end="", flush=True)
                if i == 0:
                    call("debug", "--pause-external-networking=true", "net")
            signal.pidfd_send_signal(pin, signal.SIGKILL)
            assert json.loads(call("wait", "net"))["exitStatus"] == 137
        finally:
            os.close(pin)
    finally:
        subprocess.run([*base, "delete", "-f", "net"], timeout=10, check=False)
    verify_capture(log)
    print("pause, resume, helper exit and capture passed")


def isolated(args):
    if os.stat("/proc/self/ns/net").st_ino == args.outer or socket.if_nameindex() != [(1, "lo")]:
        raise RuntimeError("expected a fresh network namespace")
    parent, child = socket.socketpair()
    parent.settimeout(6)
    pid = os.fork()
    if not pid:
        parent.close()
        try:
            serve(child)
        finally:
            child.close()
        os._exit(0)
    child.close()
    try:
        assert parent.recv(1) == b"A"
        ip("link", "set", "lo", "up")
        ip("link", "add", "rb0", "type", "veth", "peer", "name", "rb1")
        ip("link", "set", "rb1", "netns", str(pid))
        ip("address", "add", LOCAL + "/30", "dev", "rb0")
        ip("link", "set", "rb0", "mtu", "65520", "up")
        ip("route", "add", "default", "via", PEER, "dev", "rb0")
        parent.sendall(b"B")
        assert parent.recv(1) == b"C"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as trap, tempfile.TemporaryDirectory() as state:
            trap.bind(("", PORT))
            exercise(args, Path(state))
            assert not select.select([trap], [], [], .15)[0]
    finally:
        parent.close()
        _, status = os.waitpid(pid, 0)
        if status:
            raise RuntimeError(f"echo server status {status}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", default="./runb")
    parser.add_argument("--passt", required=True)
    parser.add_argument("--outer", type=int, help=argparse.SUPPRESS)
    parser.add_argument("--flag", dest="flags", action="append", default=[])
    args = parser.parse_args()
    if args.outer is None:
        ns = os.stat("/proc/self/ns/net").st_ino
        os.execvp("unshare", ["unshare", "--map-current-user", "--net", "--keep-caps",
                               sys.executable, "-B", __file__, "--outer", str(ns), *sys.argv[1:]])
    args.runtime = str(Path(args.runtime).absolute())
    args.passt = str(Path(args.passt).absolute())
    isolated(args)


if __name__ == "__main__":
    main()
