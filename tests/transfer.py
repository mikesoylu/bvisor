"""Check and time local sandbox TCP transfers without any external service."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import socket
import statistics
import subprocess
import tempfile

CLIENT = """
import socket, sys, time
size, port = map(int,sys.argv[1:3])
streams = int(sys.argv[4])
upload = sys.argv[5] == 'upload'
if upload:
    payload = (bytes(range(251)) * ((size + 250) // 251))[:size]

def transfer(_):
    with socket.create_connection((sys.argv[3], port), timeout=10) as sock:
        if upload and sock.recv(2, socket.MSG_WAITALL) != b'go':
            raise ValueError('missing server greeting')
        if streams > 1:
            barrier.wait(10)
        start = time.monotonic_ns()
        if upload:
            sock.sendall(payload)
            sock.shutdown(socket.SHUT_WR)
            if sock.recv(2, socket.MSG_WAITALL) != b'ok':
                raise ValueError('missing upload acknowledgement')
        else:
            sock.sendall(b'go')
            count = 0
            while data := sock.recv(65536):
                if data.count(b'x') != len(data):
                    raise ValueError('corrupt payload')
                count += len(data)
            if count != size:
                raise ValueError((count,size))
        return start, time.monotonic_ns()

if streams == 1:
    spans = [transfer(0)]
else:
    import concurrent.futures, threading
    barrier = threading.Barrier(streams)
    with concurrent.futures.ThreadPoolExecutor(max_workers=streams) as pool:
        spans = list(pool.map(transfer, range(streams)))
print((max(end for _,end in spans) - min(start for start,_ in spans)) / 1e9)
"""


def send(server, payload):
    conn, _ = server.accept()
    with conn:
        conn.settimeout(10)
        if conn.recv(2, socket.MSG_WAITALL) != b"go":
            raise ValueError("unexpected client message")
        conn.sendall(payload)
        conn.shutdown(socket.SHUT_WR)


def receive(server, payload):
    conn, _ = server.accept()
    with conn:
        conn.settimeout(10)
        conn.sendall(b"go")
        offset = 0
        while data := conn.recv(65536):
            if data != payload[offset:offset + len(data)]:
                raise ValueError(f"corrupt upload at offset {offset}")
            offset += len(data)
        if offset != len(payload):
            raise ValueError((offset, len(payload)))
        conn.sendall(b"ok")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", default="./runb")
    compare = parser.add_mutually_exclusive_group()
    compare.add_argument("--compare", help="alternate samples with a second bvisor build")
    compare.add_argument("--compare-option", choices=["--gvisor-gro", "--gso", "--software-gso=false",
                                                      "--tx-checksum-offload", "--rx-checksum-offload",
                                                      "--num-network-channels=2", "--num-network-channels=4",
                                                      "--num-network-channels=8"],
                         help="alternate the default with one relay option on the same binary (use =)")
    parser.add_argument("--upload", action="store_true", help="measure guest-to-host traffic through FIN")
    parser.add_argument("--mib", default=8, type=int)
    parser.add_argument("--runs", default=5, type=int)
    parser.add_argument("--streams", default=1, type=int, help="concurrent TCP connections per run (1-32)")
    parser.add_argument("--ipv6", action="store_true")
    args = parser.parse_args()
    if args.mib <= 0 or args.runs <= 0:
        parser.error("expected positive size and runs")
    if not 1 <= args.streams <= 32:
        parser.error("expected 1 to 32 streams")
    direction = "upload" if args.upload else "download"
    size = args.mib * 1024**2
    payload = (bytes(range(251)) * ((size + 250) // 251))[:size] if args.upload else b"x" * size
    gateway = "2001:db8::1" if args.ipv6 else "192.0.2.1"
    family = socket.AF_INET6 if args.ipv6 else socket.AF_INET
    runtimes = [args.runtime] + ([args.compare] if args.compare else [])
    if args.compare_option:
        runtimes.append(args.runtime)
    rates = [[] for _ in runtimes]
    with tempfile.TemporaryDirectory() as root, socket.socket(family) as server:
        server.bind(("::1" if args.ipv6 else "127.0.0.1", 0))
        server.settimeout(5)
        server.listen()
        cmd = ["--root", root, "--network=sandbox", "--host-loopback",
               "do", "python3", "-c", CLIENT, str(size), str(server.getsockname()[1]), gateway,
               str(args.streams), direction]
        with ThreadPoolExecutor(max_workers=args.streams) as pool:
            for run in range(args.runs):
                order = range(len(runtimes))
                for i in (reversed(order) if run % 2 else order):
                    results = [pool.submit(receive if args.upload else send, server, payload)
                               for _ in range(args.streams)]
                    flags = [args.compare_option] if i and args.compare_option else []
                    elapsed = float(subprocess.check_output([runtimes[i], *flags, *cmd], timeout=30))
                    for result in results:
                        result.result(timeout=10)
                    rates[i].append(args.mib * args.streams / elapsed)
    parallel = f"{args.streams} streams x " if args.streams > 1 else ""
    for i, (path, samples) in enumerate(zip(runtimes, rates)):
        if i and args.compare_option:
            path += " " + args.compare_option
        print(f"{path} {gateway} {direction} {args.runs} x {parallel}{args.mib} MiB "
              f"median={statistics.median(samples):.2f} MiB/s")


if __name__ == "__main__":
    main()
