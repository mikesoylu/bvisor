#!/usr/bin/env bash
# Exercise two fresh guest mounts against an isolated, loopback-only S3
# server. Requires JuiceFS, rclone, fusermount3 and unprivileged namespaces.
# RUNB_BASELINE=/path/to/previous adds alternating pairs to --benchmark.
set -euo pipefail

if [[ $# == 0 || $# == 1 && $1 == --benchmark ]]; then
    # The manager isn't visible in the test's PID namespace. Request a
    # delegated parent while still outside it, or use the caller's.
    if [[ -z ${RB_CGROUP_ROOT:-} && -S /run/user/$UID/systemd/private ]]; then
        # Type=oneshot waits for completion even without a session bus.
        log=$(mktemp)
        trap 'cat "$log"; rm -f "$log"' EXIT
        systemd-run --user --service-type=oneshot --collect --quiet --same-dir \
            -p Delegate=yes -p DelegateSubgroup=driver -p TimeoutStartSec=30min \
            -p "StandardOutput=file:$log" -p StandardError=inherit \
            -E "PATH=$PATH" -E "RUNB=${RUNB:-./runb}" -E "RUNB_BASELINE=${RUNB_BASELINE:-}" \
            bash -ec '
                leaf=/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)
                test "$(basename "$leaf")" = driver
                export RB_CGROUP_ROOT="$(dirname "$leaf")"
                echo +memory +pids +cpu > "$RB_CGROUP_ROOT/cgroup.subtree_control"
                exec bash "$@"
            ' bash "$0" "$@"
        exit 0
    fi
    exec unshare --user --map-root-user --mount --net --pid --fork --mount-proc \
        bash "$0" "$(realpath "${RUNB:-./runb}")" "$(command -v juicefs)" \
        "$(command -v rclone)" "$(command -v fusermount3)" "${1:-test}"
fi
[[ $# == 5 && $$ == 1 && $UID == 0 ]] || exit 2
runtime=$1
juicefs=$2
rclone=$3
helper=$4
ip link set lo up
# Even a machine with host FUSE installed must work without access to it.
if [[ -e /dev/fuse ]]; then mount --bind /dev/null /dev/fuse; fi
umask 077
base=$(mktemp -d)
server=
cleanup() {
    if [[ -n $server ]]; then kill "$server" 2>/dev/null || true; wait "$server" || true; fi
    rm -r -- "$base"
}
trap cleanup EXIT
mkdir -p "$base"/{meta,state,objects/jfs-test,home}
export HOME="$base/home" AWS_EC2_METADATA_DISABLED=true AWS_DEFAULT_REGION=us-east-1
export AWS_ACCESS_KEY_ID=runb-test AWS_SECRET_ACCESS_KEY=runb-test-secret
url=http://127.0.0.1:19000
"$rclone" serve s3 "$base/objects" --config /dev/null --addr 127.0.0.1:19000 \
    --auth-key "$AWS_ACCESS_KEY_ID,$AWS_SECRET_ACCESS_KEY" --log-level DEBUG >"$base/s3.log" 2>&1 &
server=$!
for _ in {1..50}; do
    kill -0 "$server"
    if curl -s -o /dev/null "$url/"; then break; fi
    sleep .1
done
"$juicefs" --no-agent format --storage s3 --bucket "$url/jfs-test" \
    --access-key "$AWS_ACCESS_KEY_ID" --secret-key "$AWS_SECRET_ACCESS_KEY" \
    --trash-days 0 "sqlite3://$base/meta/juice.db" guesttest

phases=(write read)
if [[ $5 == --benchmark ]]; then
    if [[ -n ${RUNB_BASELINE:-} ]]; then
        baseline=$(realpath "$RUNB_BASELINE")
        test -x "$baseline"
        phases+=(bench base base bench bench base base bench bench base)
    else
        phases+=(bench bench bench bench bench)
    fi
fi
for phase in "${phases[@]}"; do
    binary=$runtime
    flags=()
    if [[ $phase == base ]]; then binary=$baseline; flags=(--fuse); fi
    if [[ -n ${RB_CGROUP_ROOT:-} ]]; then flags+=(--cgroup-root "$RB_CGROUP_ROOT"); fi
    # The runtime runs unprivileged inside the test's private network.
    # shellcheck disable=SC2016 # Variables inside the script belong to the guest.
    timeout -k 5 90 unshare --user --map-user=1001 --map-group=1001 \
        "$binary" --root "$base/state" --network=host "${flags[@]}" "do" \
        --volume "$juicefs:/juicefs" --volume "$helper:/tools/fusermount3" \
        --volume "$base/meta:/meta:rw" /bin/sh -ec '
        export HOME=/tmp PATH=/tools:/usr/bin:/bin
        test -c /dev/fuse
        mkdir /tmp/jfs
        /juicefs --no-agent mount --no-usage-report --no-syslog --no-bgjob --backup-meta 0 \
            --cache-size 0 --cache-dir /tmp/cache --metrics 127.0.0.1:19568 \
            sqlite3:///meta/juice.db /tmp/jfs &
        daemon=$!
        for i in $(seq 1 150); do
            kill -0 "$daemon"
            if [ "$(stat -c %i /tmp/jfs)" = 1 ]; then break; fi
            sleep .1
        done
        test "$(stat -f -c %t /tmp/jfs)" = 65735546
        python3 -ISB - "$1" "$2"
        umount -i -n /tmp/jfs
        wait "$daemon"
    ' sh "$phase" "$5" <<'PY'
import concurrent.futures, errno, hashlib, os, stat, sys, time
from pathlib import Path

root = Path("/tmp/jfs")
folder = root / "files"
path = folder / "data"
size = 128 * 2**20 if sys.argv[2] == "--benchmark" else 10 * 2**20 + 3
payload = hashlib.shake_256(b"guest FUSE test").digest(size)
if sys.argv[1] in ("bench", "base"):
    expected = hashlib.sha256(payload).digest()
    del payload
    started = time.perf_counter_ns()
    with path.open("rb") as source:
        actual = hashlib.file_digest(source, "sha256").digest()
    elapsed = (time.perf_counter_ns() - started) / 1e6
    assert expected == actual
    label = "Baseline" if sys.argv[1] == "base" else "Guest"
    print(f"{label} JuiceFS 128 MiB read + SHA-256 {elapsed:.3f} ms")
    sys.exit()
if sys.argv[1] == "write":
    folder.mkdir()
    temp = folder / "temp"
    with temp.open("xb") as output:
        assert output.write(payload) == len(payload)
        output.flush()
        os.fsync(output.fileno())
    temp.rename(path)
    assert not temp.exists()
    (folder / "link").symlink_to("data")
    assert os.readlink(folder / "link") == "data"
    assert (folder / "link").is_symlink()
    assert (folder / "link").stat().st_ino == path.stat().st_ino
    with (folder / "link").open("rb") as source:
        assert source.read(64) == payload[:64]
    (folder / "link").unlink()
    for name, target, code in [("bad", "/etc/passwd", errno.EXDEV), ("cycle", "cycle", errno.ELOOP)]:
        link = folder / name
        link.symlink_to(target)
        try:
            link.stat()
        except OSError as exc:
            assert exc.errno == code, exc
        else:
            raise AssertionError("unsafe symlink accepted")
        link.unlink()
    old = os.umask(0o077)
    try:
        private = folder / "private"
        private.write_bytes(b"file")
        assert stat.S_IMODE(private.stat().st_mode) == 0o600
        private.chmod(0o640)
        assert stat.S_IMODE(private.stat().st_mode) == 0o640
        with private.open("rb") as handle:
            os.fchmod(handle.fileno(), 0o600)
        assert stat.S_IMODE(private.stat().st_mode) == 0o600
        os.utime(private, ns=(1700000000000000000, 1700000001000000000))
        assert int(private.stat().st_mtime) == 1700000001
        private.unlink()
    finally:
        os.umask(old)
    with (folder / "append").open("wb") as out:
        out.write(b"a")
    with (folder / "append").open("ab") as out:
        out.write(b"b")
    assert (folder / "append").read_bytes() == b"ab"
    (folder / "append").unlink()
assert os.listdir(folder) == ["data"]
assert path.stat().st_size == len(payload)
with path.open("rb") as source:
    assert os.pread(source.fileno(), 17, 12345) == payload[12345:12362]
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        requests = [(i * 111111, pool.submit(os.pread, source.fileno(), 65536, i * 111111))
                    for i in range(48)]
        for start, result in requests:
            assert result.result(10) == payload[start:start + 65536]
    assert source.tell() == 0
    assert source.read() == payload
    assert source.seek(-3, os.SEEK_END) == len(payload) - 3
    assert source.read() == payload[-3:]
print(sys.argv[1], len(payload), hashlib.sha256(payload).hexdigest())
PY
done
test -n "$(find "$base/objects" -type f -path '*/chunks/*' -print -quit)"
echo 'Guest JuiceFS write, unmount and fresh read passed'
