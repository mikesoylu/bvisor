"""Run Docker Engine and a local BusyBox image in a diskless, offline QEMU VM.

Requires trusted Linux amd64 Docker, containerd, runc, static BusyBox,
QEMU and a static C toolchain. Rootless tests additionally need RootlessKit, the Docker
proxies and uidmap. Bridge tests use dnsmasq in the VM. The host daemon,
its images and its config are never used.
"""
from pathlib import Path
import lzma
import re
import shutil
import struct
import subprocess
import tempfile

import linux_vm


SETUP = linux_vm.INIT + r"""
(
    set -e
    mkdir -p /var/lib /var/log /etc/docker
    ln -s /run /var/run
    echo 'root:x:0:0:root:/root:/bin/sh' >/etc/passwd
    echo 'root:x:0:' >/etc/group
    echo 'docker:x:999:' >>/etc/group
    echo '127.0.0.1 localhost' >/etc/hosts
    touch /etc/resolv.conf
    echo owner-only >/tmp/private-file
    chown 1234:1234 /tmp/private-file
    chmod 600 /tmp/private-file
    mkdir /tmp/bind-source
    ln /tmp/private-file /tmp/bind-source/owner-only
    chmod 1777 /tmp/bind-source
    ip link set lo up
    insmod /etc/overlay.ko
    # Allow Docker to resolve an explicit --device request in the VM.
    # No runtime may pass this device through to the guest.
    test -c /dev/fuse || mknod /dev/fuse c 10 229
    if [ -e /etc/bridge.ko ]; then
        for module in llc stp bridge veth; do insmod /etc/"$module".ko; done
    fi
    cat >/etc/start-engine <<'ENGINE'
    set -e
    if [ -f /etc/notify-credentials ]; then export BVISOR_SHIM_PLATFORM=notify; fi
    if [ -e /etc/bridge.ko ]; then
        # Both the host and an independent HTTP origin have TEST-NET
        # addresses. Everything stays inside the diskless, offline VM.
        ip link set lo up
        ip addr add 198.51.100.99/32 dev lo
        ip addr add 10.2.0.53/32 dev lo
        mkdir /tmp/origin
        echo private-test-origin >/tmp/origin/marker
        /bin/busybox httpd -p 198.51.100.99:18083 -h /tmp/origin
        unshare -n sh -ec '
            touch /tmp/peer-ready
            for i in $(seq 100); do
                [ -e /tmp/origin-ready ] && break
                sleep 0.1
            done
            ip link set lo up
            ip link set origin0 up
            ip addr add 198.51.100.42/24 dev origin0
            ip route add default via 198.51.100.1
            exec /bin/busybox httpd -f -p 198.51.100.42:18083 -h /tmp/origin
        ' &
        peer=$!
        for i in $(seq 100); do
            [ -e /tmp/peer-ready ] && break
            kill -0 "$peer"
            sleep 0.1
        done
        /usr/bin/ip link add origin-host type veth peer name origin0
        /usr/bin/ip link set origin0 netns "$peer"
        ip link set origin-host up
        ip addr add 198.51.100.1/24 dev origin-host
        echo 1 >/proc/sys/net/ipv4/ip_forward
        touch /tmp/origin-ready
        wget -T 3 -qO- http://198.51.100.99:18083/marker | grep -qx private-test-origin
        dnsmasq --no-daemon --conf-file=/dev/null --no-hosts --no-resolv --no-poll \
            --user=root --group=root --listen-address=10.2.0.53 --bind-interfaces \
            --address=/origin.test/198.51.100.42 &
        /bin/busybox httpd -p 10.2.0.53:18083 -h /tmp/origin
        set -- --bip=172.26.0.1/24 "$@"
    else
        set -- --bridge=none "$@"
    fi
    driver=cgroupfs
    if [ -x /usr/lib/systemd/systemd ]; then driver=systemd; fi
    exec dockerd --exec-opt native.cgroupdriver="$driver" --storage-driver="$(cat /etc/storage-driver)" \
        --userland-proxy=false --iptables=false --ip-masq=false --ip-forward=false "$@"
ENGINE
    ln -s /bin/runb /bin/containerd-shim-runb-v1
    # The VM's init has CAP_SETGID, including before RootlessKit starts.
    # Verify standalone one-ID launches against the actual DAC checks.
    for part in bin dev etc proc sys tmp; do mkdir -p "/tmp/fixed/rootfs/$part"; done
    cp /bin/credentials /tmp/fixed/rootfs/bin/
    touch /tmp/fixed/rootfs/permit /tmp/fixed/rootfs/deny
    chown 123:0 /tmp/fixed/rootfs/permit
    chown 123:123 /tmp/fixed/rootfs/deny
    chmod 040 /tmp/fixed/rootfs/permit /tmp/fixed/rootfs/deny
    for count in 0 2; do
        groups='[]'
        if [ "$count" = 2 ]; then groups='[456,456]'; fi
        cat >/tmp/fixed/config.json <<BUNDLE
{"ociVersion":"1.1.0","root":{"path":"rootfs","readonly":true},
"process":{"args":["/bin/credentials","fixed-$count"],"cwd":"/",
"user":{"uid":123,"gid":456,"additionalGids":$groups}},
"mounts":[{"type":"proc","source":"proc","destination":"/proc","options":["ro","nosuid","nodev","noexec"]}],
"linux":{"namespaces":[{"type":"pid"},{"type":"ipc"},{"type":"network"},{"type":"mount"},{"type":"uts"},{"type":"user"}]}}
BUNDLE
        runb --root=/tmp/fixed-state --network=none --ignore-cgroups \
            --require-empty-groups run -b /tmp/fixed "groups-$count" \
            </dev/null >/tmp/fixed-output 2>&1 || { cat /tmp/fixed-output; exit 1; }
    done
    echo 'Standalone mapped group checks passed'
    # Both engines import a root-owned image, including in the rootless VM.
    mkdir -p /tmp/img/bin /tmp/img/dev /tmp/img/proc /tmp/img/sys /tmp/img/etc /tmp/img/tmp
    # Include real group memberships like those in the registry images.
    echo 'root:x:0:0:root:/root:/bin/sh' >/tmp/img/etc/passwd
    printf 'root:x:0:root\nbin:x:1:root\nwheel:x:10:root\n' >/tmp/img/etc/group
    cp /bin/busybox /tmp/img/bin/
    cp /bin/credentials /tmp/img/bin/
    if [ -x /bin/network ]; then cp /bin/network /tmp/img/bin/; fi
    cp -r /etc/fuse-probe /tmp/img/
    ln -s busybox /tmp/img/bin/uname
    ln -s busybox /tmp/img/bin/sh
    chmod 1777 /tmp/img/tmp
    tar -C /tmp/img -cf /tmp/image.tar .
"""


ROOTFUL = r"""
    export HOME=/root
    # This diskless VM has no systemd manager. Supply a cgroupfs delegation.
    export BVISOR_SHIM_CGROUP_ROOT=/sys/fs/cgroup/docker
    echo "+cpu +memory +pids" >/sys/fs/cgroup/cgroup.subtree_control
    mkdir -p "$BVISOR_SHIM_CGROUP_ROOT/daemon"
    echo 1073741824 >"$BVISOR_SHIM_CGROUP_ROOT/memory.max"
    echo 1024 >"$BVISOR_SHIM_CGROUP_ROOT/pids.max"
    echo "+cpu +memory +pids" >"$BVISOR_SHIM_CGROUP_ROOT/cgroup.subtree_control"
    echo 0 >"$BVISOR_SHIM_CGROUP_ROOT/daemon/cgroup.procs"
    sh /etc/start-engine -H unix:///run/docker.sock >/tmp/daemon.log 2>&1 &
    daemon=$!
    for i in $(seq 100); do
        [ -S /run/docker.sock ] && break
        kill -0 "$daemon"
        sleep 0.2
    done
    docker version --format '{{.Server.Version}}'
    runb install --shim --default </dev/null >/tmp/install 2>&1 || { cat /tmp/install; exit 1; }
    runb install --shim --fuse=false --runtime=runb-no-fuse </dev/null >/tmp/install 2>&1 || { cat /tmp/install; exit 1; }
    kill -HUP "$daemon"
    sh /etc/check-docker
"""


ROOTLESS = r"""
    echo 'test:x:1000:1000:test:/home/test:/bin/sh' >>/etc/passwd
    echo 'test:x:1000:' >>/etc/group
    echo 'test:100000:65536' >/etc/subuid
    cp /etc/subuid /etc/subgid
    mkdir -p /run/user/1000 /home/test
    chown 1000:1000 /run/user/1000 /home/test
    chmod 700 /run/user/1000
    # Only in this VM. The shim checks the daemon's system directories.
    chmod 0755 /usr /usr/bin /usr/bin/dockerd
    chmod 4755 /usr/bin/newuidmap /usr/bin/newgidmap
    # Keep both paths bounded. For systemd, mimic the delegation made by
    # PID 1 to the real user manager and run it inside this VM only.
    base=/sys/fs/cgroup/login
    echo "+cpu +memory +pids" >/sys/fs/cgroup/cgroup.subtree_control
    if [ -x /usr/lib/systemd/systemd ]; then
        mkdir -p /run/systemd/system /etc/systemd/user
        echo 01234567012345670123456701234567 >/etc/machine-id
        printf '[Unit]\nDescription=Test user manager\nDefaultDependencies=no\n' >/etc/systemd/user/default.target
        base=/sys/fs/cgroup/user.slice/user-1000.slice
        mkdir -p "$base"
        echo "+cpu +memory +pids" >/sys/fs/cgroup/user.slice/cgroup.subtree_control
        echo "+cpu +memory +pids" >"$base/cgroup.subtree_control"
        base=$base/user@1000.service
    fi
    mkdir -p "$base/daemon"
    echo 1073741824 >"$base/memory.max"
    echo 1024 >"$base/pids.max"
    echo "+cpu +memory +pids" >"$base/cgroup.subtree_control"
    chown 1000:1000 "$base" "$base/cgroup.procs" "$base/cgroup.subtree_control" "$base/cgroup.threads"
    if [ -x /usr/lib/systemd/systemd ]; then
        echo 'ID=debian' >/etc/os-release
        mkdir "$base/init.scope"
        chown 1000:1000 "$base/init.scope" "$base/init.scope/cgroup.procs" "$base/daemon/cgroup.procs"
    fi
    echo 0 >"$base/daemon/cgroup.procs"
    cat >/home/test/start <<'SCRIPT'
    set -e
    test "$(id -u)" = 1000
    export PATH=/bin:/sbin:/usr/bin:/usr/sbin HOME=/home/test USER=test XDG_RUNTIME_DIR=/run/user/1000
    export DOCKER_HOST=unix:///run/user/1000/docker.sock
    if [ -x /usr/lib/systemd/systemd ]; then
        (
            echo 0 >/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/init.scope/cgroup.procs
            exec /usr/lib/systemd/systemd --user --log-target=console
        ) >/tmp/manager.log 2>&1 &
        manager=$!
        for i in $(seq 100); do
            [ -S /run/user/1000/systemd/private ] && break
            kill -0 "$manager" || { wait "$manager" || echo "manager exit $?"; tail -24 /tmp/manager.log; exit 1; }
            sleep 0.1
        done
        test -S /run/user/1000/systemd/private || { cat /tmp/manager.log; exit 1; }
    else
        export BVISOR_SHIM_CGROUP_ROOT=/sys/fs/cgroup/login
    fi
    config="$HOME/.config/docker/daemon.json"
    mkdir -p "$HOME/.config/docker"
    runb install --config_file "$config" --shim --default
    runb install --config_file "$config" --shim --fuse=false --runtime=runb-no-fuse
    set --
    if [ -e /etc/bridge.ko ]; then set -- unshare -n; fi
    rootlesskit --net=host --copy-up=/run --copy-up=/etc --state-dir="$XDG_RUNTIME_DIR/docker-rootless" \
        "$@" sh /etc/start-engine --rootless --config-file="$config" -H "$DOCKER_HOST" >/tmp/daemon.log 2>&1 &
    daemon=$!
    for i in $(seq 100); do
        [ -S "$XDG_RUNTIME_DIR/docker.sock" ] && break
        kill -0 "$daemon"
        sleep 0.2
    done
    docker info --format '{{json .SecurityOptions}}' | grep '"name=rootless"'
    sh /etc/check-docker
SCRIPT
    su -s /bin/sh test -c 'sh /home/test/start'
"""


CHECKS = r"""
    set -e
    for i in $(seq 20); do
        docker info --format '{{json .Runtimes}}' >/tmp/runtimes
        grep -q '"runb":' /tmp/runtimes && break
        sleep 0.2
    done
    grep -q '"runb":' /tmp/runtimes
    grep -q '"runb-no-fuse":' /tmp/runtimes
    test "$(docker info --format '{{.DefaultRuntime}}')" = runb
    docker import - local/busybox:demo </tmp/image.tar
    if [ -e /etc/bridge.ko ]; then
        timeout 45 docker run --rm --dns 10.2.0.53 local/busybox:demo sh -ec '
            test "$(/bin/busybox wget -T 5 -qO- http://198.51.100.42:18083/marker)" = private-test-origin
            test "$(/bin/busybox wget -T 5 -qO- http://origin.test:18083/marker)" = private-test-origin
            /bin/busybox nc -w 2 10.2.0.53 53 </dev/null
            for dest in 169.254.169.254 169.254.1.1 172.26.0.1 10.2.0.53 192.168.1.1 100.64.0.1 \
                        198.51.100.99 198.51.100.1; do
                /bin/busybox nc -w 1 "$dest" 18083 2>&1 | /bin/busybox grep -i "permission denied"
            done
            /bin/busybox nc -w 1 10.2.0.54 53 2>&1 | /bin/busybox grep -i "permission denied"
        '
        echo 'Docker bridge, resolver, host and private route checks passed'
        if [ "$(id -u)" = 0 ]; then
            # Force the bridge to resolve the container again while the
            # container still knows its gateway. A fresh launch hides this.
            task=$(timeout 45 docker run -d --dns 10.2.0.53 local/busybox:demo /bin/busybox sleep 120)
            pid=$(docker inspect --format '{{.State.Pid}}' "$task")
            addr=$(docker inspect --format '{{.NetworkSettings.IPAddress}}' "$task")
            /usr/bin/nsenter -t "$pid" -n sh -ec 'echo 2 >/proc/sys/net/ipv4/conf/all/rp_filter'
            fetch_marker() {
                timeout 20 docker exec "$task" /bin/busybox wget -T 5 -qO- "http://$1:18083/marker" |
                    grep -qx private-test-origin
            }
            fetch_marker origin.test
            /usr/bin/ip neigh del "$addr" dev docker0
            fetch_marker 198.51.100.42
            /usr/bin/ip neigh del "$addr" dev docker0
            fetch_marker origin.test
            docker rm -f "$task"
            echo 'Docker DNS and HTTP after bridge neighbor expiry passed'
        fi
        sender_mode=unix-credentials
        if [ -f /etc/notify-credentials ]; then sender_mode=unix-credentials-notify; fi
        timeout 45 docker run --rm --user 123:456 local/busybox:demo /bin/credentials "$sender_mode"
    fi
    guest() {
        timeout 45 docker run --rm --network=none local/busybox:demo "$@"
    }
    guest uname -r >/tmp/release
    cat /tmp/release
    grep -qxF '6.1.0-bvisor' /tmp/release
    test "$(guest /bin/busybox id -G)" = "0 1 10"
    if [ -f /etc/notify-credentials ]; then
        task=$(timeout 45 docker run -d --network=none local/busybox:demo /bin/busybox sleep 120)
        pid=$(docker inspect --format '{{.State.Pid}}' "$task")
        test "$(awk '/^TracerPid:/ {print $2}' /proc/"$pid"/status)" = 0
        active=no
        for comm in $(/bin/busybox grep -l '^rb-docker-ipc$' /proc/[0-9]*/comm 2>/dev/null); do
            if /bin/busybox awk '
                $1 == "Seccomp:" && $2 == "2" { filtered=1 }
                $1 == "NoNewPrivs:" && $2 == "1" { locked=1 }
                END { exit !(filtered && locked) }' "${comm%/*}/status"; then
                active=yes
            fi
        done
        test "$active" = yes || { echo "missing confined Docker IPC worker"; exit 1; }
        timeout 45 docker exec --user 123:456 "$task" /bin/credentials pointer-changes
        docker rm -f "$task"
        guest /bin/credentials pointer-changes
        echo 'Docker checks passed'
        exit 0
    fi
    guest /bin/credentials
    timeout 45 docker run --rm --network=none --user 123:456 local/busybox:demo /bin/credentials identity
    timeout 45 docker run --rm --network=none --cap-drop=ALL local/busybox:demo /bin/credentials empty-capabilities
    guest /bin/credentials notify
    guest /bin/credentials metadata
    # The permission checks alone would also pass on a native fallback.
    # Require a live rb-files child with all 2,048 supplementary groups.
    actor=$(timeout 45 docker run -d --network=none local/busybox:demo /bin/credentials groups)
    active=no
    for i in $(seq 50); do
        for comm in $(/bin/busybox grep -l '^rb-files$' /proc/[0-9]*/comm 2>/dev/null); do
            if /bin/busybox awk '$1 == "Groups:" && NF == 2049 { found=1 } END { exit !found }' \
                    "${comm%/*}/status"; then
                active=yes
                break 2
            fi
        done
        sleep 0.1
    done
    test "$active" = yes || { echo "missing grouped Docker filesystem worker"; exit 1; }
    timeout 45 docker exec "$actor" /bin/credentials metadata
    bundle="${XDG_RUNTIME_DIR:-/run}/docker/containerd/daemon/io.containerd.runtime.v2.task/moby/$actor"
    runb --root "$bundle/.bvisor/tasks" export-metrics "$actor" >/tmp/queue-metrics
    awk '/^bvisor_mqueue_owned_messages_total[{]/ && $NF >= 2 { seen=1 }
         /^bvisor_vfs_positioned_total[{]/ && $NF >= 24 { status_read=1 }
         /^bvisor_vfs_masks_total[{]/ && $NF >= 2 { reused=1 }
         /^bvisor_vfs_actor_credentials_total[{]/ && $NF >= 2 { checked=1 }
         /^bvisor_vfs_actor_inotify_total[{]/ && $NF == 4 { watched=1 }
         /^bvisor_mqueue_private_waiters[{]/ && $NF == 1 { pending=1 }
         /^bvisor_mqueue_native_waiters[{]/ && $NF == 0 { local_only=1 }
         END { exit !(seen && status_read && reused && checked && watched && pending && local_only) }' /tmp/queue-metrics || { cat /tmp/queue-metrics; exit 1; }
    docker rm -f "$actor"
    # First taskset runs in a child targeting the shell. The second
    # replaces that same shell, so its explicit PID now selects itself.
    # Reapply the existing mask so neither path changes the allocation.
    affinity='
        status=$(/bin/busybox taskset -p $$)
        mask=${status##* }
        if /bin/busybox taskset -p "$mask" $$ >/tmp/affinity 2>&1; then exit 1; fi
        /bin/busybox grep -qi "operation not permitted" /tmp/affinity
        exec /bin/busybox taskset -p "$mask" $$
    '
    guest sh -ec "$affinity"
    if [ -x /bin/network ]; then
        network_failure() {
            status=$1
            echo "Docker network probe failed during $2 (exit $status)" >&2
            if [ -n "$net_task" ]; then
                timeout 5 docker inspect --format '{{json .State}}' "$net_task" >&2 || true
                timeout 5 docker logs --tail 32 "$net_task" >&2 || true
            fi
            exit "$status"
        }
        net_task=$(timeout 45 docker run -d --user 123:456 local/busybox:demo /bin/network hold) ||
            network_failure "$?" "container start"
        timeout 45 docker exec --user 123:456 "$net_task" sh -ec '
            for i in $(/bin/busybox seq 100); do
                [ ! -f /tmp/addresses-ready ] || exit 0
                /bin/busybox sleep 0.1
            done
            exit 1
        ' || network_failure "$?" "address setup"
        for role in rb-docker-ip rb-docker-udp; do
            active=no
            for comm in $(/bin/busybox grep -l "^$role$" /proc/[0-9]*/comm 2>/dev/null); do
                if /bin/busybox awk '
                    $1 == "CapEff:" && $2 == "0000000000000000" { empty=1 }
                    $1 == "Seccomp:" && $2 == "2" { filtered=1 }
                    $1 == "NoNewPrivs:" && $2 == "1" { locked=1 }
                    END { exit !(empty && filtered && locked) }' "${comm%/*}/status"; then
                    active=yes
                fi
            done
            test "$active" = yes || { echo "missing confined Docker worker $role"; exit 1; }
        done
        timeout 45 docker exec --user 0:0 "$net_task" /bin/network ||
            network_failure "$?" "socket checks for 0:0"
        timeout 45 docker exec --user 123:456 "$net_task" /bin/network ||
            network_failure "$?" "socket checks for 123:456"
        # Both daemon modes use the task bundle as the shim state root.
        # Require mediated queries, including aliases and accepted TCP.
        bundle="${XDG_RUNTIME_DIR:-/run}/docker/containerd/daemon/io.containerd.runtime.v2.task/moby/$net_task"
        runb --root "$bundle/.bvisor/tasks" export-metrics "$net_task" >/tmp/net-metrics
        awk '
            /^bvisor_bridge_endpoints_total[{]/ && $NF >= 8 { adopted=1 }
            /^bvisor_bridge_queries_total[{]/ && $NF >= 72 { queries=1 }
            /^bvisor_bridge_connects_total[{]/ && $NF >= 4 { connected=1 }
            # IPv4 alone exercises eight reads and five writes per identity.
            # Even an IPv6-enabled namespace cannot hit these minima using
            # only nonblocking operations.
            /^bvisor_bridge_vector_reads_total[{]/ && $NF >= 27 { reads=1 }
            /^bvisor_bridge_vector_writes_total[{]/ && $NF >= 17 { writes=1 }
            # IPv4 alone sends both scalar and vectored TCP writes through
            # client duplicates and the accepted stream at both identities.
            /^bvisor_bridge_tcp_writes_total[{]/ && $NF >= 8 { tcp_writes=1 }
            /^bvisor_bridge_tcp_vectors_total[{]/ && $NF >= 6 { tcp_vectors=1 }
            /^bvisor_bridge_tcp_sendmsg_total[{]/ && $NF >= 16 { tcp_sendmsg=1 }
            /^bvisor_bridge_tcp_sends_total[{]/ && $NF >= 16 { tcp_send=1 }
            # A timeout, an interrupted send and a successful retry for each identity.
            /^bvisor_bridge_tcp_send_waits_total[{]/ && $NF >= 6 { send_wait=1 }
            /^bvisor_bridge_udp_sendmsg_total[{]/ && $NF >= 16 { udp_sendmsg=1 }
            /^bvisor_bridge_udp_sendto_total[{]/ && $NF >= 16 { udp_sendto=1 }
            /^bvisor_bridge_udp_recvfrom_total[{]/ && $NF >= 32 { udp_recvfrom=1 }
            # Both identities peek eight messages and consume each one
            # through a single-entry batch for each IPv4 socket type.
            /^bvisor_bridge_tcp_recvmsg_total[{]/ && $NF >= 32 { tcp_recvmsg=1 }
            /^bvisor_bridge_udp_recvmsg_total[{]/ && $NF >= 32 { udp_recvmsg=1 }
            /^bvisor_bridge_outgoing_total[{]/ && $NF >= 14 { outgoing=1 }
            /^bvisor_bridge_unread_total[{]/ && $NF >= 12 { unread=1 }
            # Three of the five UDP writes exceed the filesystem worker limit.
            /^bvisor_bridge_scalar_reads_total[{]/ && $NF >= 16 { scalar_in=1 }
            # Each caller exercises low and high recv aliases and waits
            # for a UDP sender that exits immediately after transmission.
            /^bvisor_bridge_tcp_recv_total[{]/ && $NF >= 16 { tcp_recv=1 }
            /^bvisor_bridge_udp_recv_total[{]/ && $NF >= 16 { udp_recv=1 }
            /^bvisor_bridge_recv_waits_total[{]/ && $NF >= 2 { recv_wait=1 }
            # Each identity times out on two aliases of both transports.
            /^bvisor_bridge_read_waits_total[{]/ && $NF >= 8 { byte_wait=1 }
            /^bvisor_bridge_readv_waits_total[{]/ && $NF >= 8 { vector_wait=1 }
            /^bvisor_bridge_scalar_writes_total[{]/ && $NF >= 10 { scalar_out=1 }
            END { exit !(adopted && queries && connected && reads && writes && tcp_writes && tcp_vectors && tcp_sendmsg && tcp_send && send_wait && udp_sendmsg && udp_sendto && udp_recvfrom && tcp_recvmsg && udp_recvmsg && unread && outgoing && scalar_in && scalar_out && tcp_recv && udp_recv && recv_wait && byte_wait && vector_wait) }
        ' /tmp/net-metrics || { cat /tmp/net-metrics; exit 1; }
        docker rm -f "$net_task"
        echo "Docker IP identity changes passed"
    fi
    # Check real Linux credentials on a file belonging to an unrelated
    # UID. In the rootless VM create it before changing to the login UID.
    cap_mask() {
        runtime=$1
        shift
        timeout 30 docker run --rm --runtime="$runtime" --network=none "$@" local/busybox:demo \
            /bin/busybox grep '^CapEff:' /proc/self/status | awk '{print $2}'
    }
    check_caps() {
        expected=$1
        shift
        actual=$(cap_mask "$@")
        test "$actual" = "$expected" || { echo "CapEff $* got $actual expected $expected"; exit 1; }
    }
    check_caps 00000000000004fb runb
    check_caps 0000000000000000 runb --cap-drop=ALL
    check_caps 0000000000000008 runb --cap-drop=ALL --cap-add=FOWNER
    check_caps 0000000000000010 runb --cap-drop=ALL --cap-add=FSETID
    check_caps 0000000000000000 runb --cap-drop=ALL --cap-add=DAC_READ_SEARCH
    private_file() {
        timeout 30 docker run --rm --network=none --mount type=bind,src=/tmp/private-file,dst=/check,readonly \
            "$@" local/busybox:demo sh -ec '
                test -f /check
                if /bin/busybox cat /check 2>/dev/null; then exit 0; fi
                echo denied
            '
    }
    test "$(private_file --cap-drop=ALL --cap-add=FOWNER)" = denied
    test "$(private_file)" = denied
    test "$(private_file --user 1234:1234)" = denied
    # A recursive directory bind has the same mapping as a file bind.
    timeout 30 docker run --rm --network=none -v /tmp/bind-source:/data local/busybox:demo sh -ec '
        test -f /data/owner-only
        if /bin/busybox cat /data/owner-only 2>/dev/null; then exit 1; fi
        echo durable >/data/created
    '
    test "$(cat /tmp/bind-source/created)" = durable
    echo 'Docker host bind identity checks passed'
    if [ "$(id -u)" = 0 ]; then
        test "$(private_file --runtime=runc --user 1234:1234)" = owner-only
        test "$(stat -c '%u:%g:%a' /tmp/private-file)" = 1234:1234:600
        test "$(stat -c '%u:%g' /tmp/bind-source/created)" = 0:0
        # runc grants the engine default. runb projects it onto the
        # supported subset. Single supported grants must match exactly.
        check_caps 00000000a80425fb runc
        check_caps 0000000000000000 runc --cap-drop=ALL
        for cap in CHOWN DAC_OVERRIDE FOWNER FSETID KILL SETGID SETUID NET_BIND_SERVICE; do
            reference=$(cap_mask runc --cap-drop=ALL --cap-add="$cap")
            test -n "$reference"
            check_caps "$reference" runb --cap-drop=ALL --cap-add="$cap"
        done
        test "$(private_file --runtime=runc --cap-drop=ALL --cap-add=FOWNER)" = denied
        echo 'Docker runc capability comparisons passed'
    fi
    echo 'Docker capability checks passed'
    if [ "$(id -u)" = 0 ]; then
        check_caps 00000000000004fb runb --cap-add=SYS_ADMIN
        check_caps 00000000000004fb runb --cap-add=ALL
        if timeout 30 docker run --rm --network=none --device=/dev/fuse local/busybox:demo \
                /bin/busybox true >/tmp/device-error 2>&1; then exit 1; fi
        grep -q 'unsupported device: /dev/fuse' /tmp/device-error || { cat /tmp/device-error; exit 1; }
    fi
    device_check() {
        timeout 30 docker run --rm --network=none --runtime="$1" local/busybox:demo sh -ec '
            for dev in null zero random urandom tty full; do test -c "/dev/$dev"; done
            for dev in zero random urandom; do
                /bin/busybox dd if="/dev/$dev" of=/dev/null bs=1 count=1 2>/dev/null
            done
            exec 3>/dev/full
            if echo test >&3; then exit 1; fi
        '
    }
    device_check runb
    if [ "$(id -u)" = 0 ]; then device_check runc; fi
    echo 'Docker device and profile checks passed'
    # Feed a real PTY to the Docker CLI as well as to the interactive
    # shell. The image uses the ordinary supplementary memberships.
    printf '%s\n' '/bin/busybox tty' 'echo flags="$-"' '/bin/busybox id -G' 'echo tty-active >/dev/tty' 'exit' |
        timeout 45 script -qec 'docker run --rm -it --network=none local/busybox:demo /bin/sh' /dev/null \
        >/tmp/console 2>&1 || { cat /tmp/console; exit 1; }
    tr -d '\r' </tmp/console >/tmp/tty
    grep -qx '/dev/pts/0' /tmp/tty || { cat /tmp/tty; exit 1; }
    grep -qx tty-active /tmp/tty
    grep -q '^flags=.*m' /tmp/tty
    grep -qx '0 1 10' /tmp/tty
    if grep -qi 'job control turned off' /tmp/tty; then exit 1; fi
    echo 'Docker interactive shell checks passed'
    # Keep the same container and image across starts, including one
    # Docker volume and one explicit host path inside this offline VM.
    mkdir /tmp/retained
    docker volume create retained
    snapshot=$(docker run -d --network=none -v retained:/data -v /tmp/retained:/bind \
        local/busybox:demo sh -ec '
            test ! -e /session
            if test -e /data/note; then
                test "$(/bin/busybox cat /data/note)" = persistent
                test "$(/bin/busybox cat /bind/note)" = durable
                echo restarted
                exit
            fi
            echo persistent >/data/note
            echo durable >/bind/note
            echo "# guest-only" >>/etc/hosts
            echo "# guest-only" >>/etc/resolv.conf
            echo scratch >/session
            exec /bin/busybox sleep 120
        ')
    test "$(docker exec "$snapshot" /bin/busybox cat /session)" = scratch
    test "$(cat /tmp/retained/note)" = durable
    docker exec "$snapshot" /bin/busybox grep -qx '# guest-only' /etc/hosts
    docker exec "$snapshot" /bin/busybox grep -qx '# guest-only' /etc/resolv.conf
    for path in $(docker inspect --format '{{.HostsPath}} {{.ResolvConfPath}}' "$snapshot"); do
        test -f "$path"
        if grep -q 'guest-only' "$path"; then echo "modified engine file $path"; exit 1; fi
    done
    docker stop -t 1 "$snapshot"
    if docker cp "$snapshot:/session" /tmp/snapshot-file >/dev/null 2>&1; then exit 1; fi
    test "$(timeout 45 docker start -a "$snapshot")" = restarted
    docker rm "$snapshot"
    docker volume rm retained
    echo 'Docker disposable root and persistent volume checks passed'
    start_server() {
        docker run --rm -d --network=none local/busybox:demo sh -ec '
            test ! -e /tmp/marker
            echo "$1" >/tmp/marker
            exec /bin/busybox httpd -f -p 127.0.0.1:18082 -h /tmp
        ' worker "$1"
    }
    read_server() {
        timeout 15 docker exec "$1" /bin/busybox wget -T 5 -qO- http://127.0.0.1:18082/marker
    }
    task=$(start_server first)
    # The delegated parent has 1 GiB and 1024 tasks. Neither ceiling
    # was requested by the CLI. Both should retain a quarter for the host.
    test "$(docker exec "$task" /bin/busybox cat /sys/fs/cgroup/pids.max)" = 768
    test "$(docker exec "$task" /bin/busybox cat /sys/fs/cgroup/memory.max)" = 805306368
    docker exec "$task" /bin/busybox cat /sys/fs/cgroup/cpu.max | grep -Eq '^[1-9][0-9]* 100000$'
    echo 'Docker delegated limit checks passed'
    pid=$(docker inspect --format '{{.State.Pid}}' "$task")
    manager=$(awk '/^PPid:/ {print $2}' /proc/"$pid"/status)
    test "$manager" -gt 0
    test "$(awk '/^TracerPid:/ {print $2}' /proc/"$pid"/status)" = "$manager"
    echo 'Docker default systrap checks passed'
    docker exec "$task" sh -ec "$affinity"
    echo 'Docker init and exec process control checks passed'
    if [ "$(id -u)" = 0 ]; then
        launcher=
        decoder=
        for child in $(cat "/proc/$manager/task/$manager/children"); do
            case "$(cat "/proc/$child/comm")" in
                rb-exec) launcher=$child ;;
                rb-fuse-parser) decoder=$child ;;
            esac
        done
        test -n "$launcher"
        test -n "$decoder"
        for field in CapInh CapEff CapPrm CapAmb CapBnd; do
            grep -q "^$field:.*0000000000000000$" "/proc/$decoder/status"
        done
        for helper in "$manager" "$launcher" "$decoder"; do
            grep -q '^NoNewPrivs:.*1$' "/proc/$helper/status"
            grep -q '^Seccomp:.*2$' "/proc/$helper/status"
        done
        for field in CapEff CapPrm; do
            grep -q "^$field:.*0000000000080020$" "/proc/$manager/status"
        done
        grep -q '^CapBnd:.*0000000000000000$' "/proc/$manager/status"
        grep -q '^CapEff:.*0000000000200120$' "/proc/$launcher/status"
        grep -q '^CapPrm:.*00000000002005fb$' "/proc/$launcher/status"
        grep -q '^CapBnd:.*00000000000004fb$' "/proc/$launcher/status"
        test "/proc/$manager/root" -ef "/proc/$launcher/root"
        echo 'Docker supervisor privilege checks passed'
        top=/proc/$manager/root
        test -r "$top/proc/self/status"
        test -c "$top/dev/null"
        test -f /tmp/image.tar
        test ! -e "$top/tmp/image.tar"
        test ! -e "$top/etc/passwd"
        test ! -e "$top/usr/bin/dockerd"
        echo 'Docker supervisor filesystem checks passed'
    fi
    # Offline VM with no external interface. The local prohibit routes
    # must return EACCES even without a bridge or a default route.
    docker exec "$task" sh -ec '
        test "$(ulimit -Hc)" = 0
        /bin/busybox grep -q "^NoNewPrivs:.*1" /proc/self/status
        /bin/busybox mkdir /tmp/dir
        echo test > /tmp/from
        /bin/busybox mv /tmp/from /tmp/dir/to
        /bin/busybox nc -w 1 169.254.169.254 80 2>&1 | /bin/busybox grep -i "permission denied"
    '
    echo 'Docker isolation checks passed'
    test "$(docker exec "$task" /bin/busybox id -G)" = "0 1 10"
    docker exec "$task" /bin/busybox grep -q '^CapEff:.*00000000000004fb' /proc/self/status
    test "$(docker exec --user 0:0 "$task" /bin/busybox id -G)" = "0"
    docker exec --user 123:456 "$task" /bin/credentials identity || {
        status=$?
        echo "Docker non-root exec credential check exited $status"
        exit "$status"
    }
    peer=$(start_server second)
    test "$(read_server "$task")" = first
    test "$(read_server "$peer")" = second
    docker update --pids-limit=1 "$task"
    if timeout 15 docker exec "$task" /bin/busybox true >/tmp/full-task 2>&1; then exit 1; fi
    grep -q 'errno 11' /tmp/full-task
    test "$(docker inspect --format '{{.State.Running}}' "$task")" = true
    test "$(read_server "$peer")" = second
    docker rm -f "$task"
    test "$(read_server "$peer")" = second
    # Only the diskless test VM performs this check. The write is
    # bounded even if a controller is broken. A partial OOM that kills
    # only dd causes a normal shell exit and fails the test.
    pressure=$(timeout 45 docker run -d --network=none --memory=32m --memory-swap=32m \
        --tmpfs /pressure:size=64m local/busybox:demo sh -c '
            until test -e /tmp/ready; do /bin/busybox sleep 1; done
            test "$(/bin/busybox cat /sys/fs/cgroup/memory.max)" = 33554432 || exit 60
            test "$(/bin/busybox cat /sys/fs/cgroup/memory.oom.group)" = 1 || exit 61
            /bin/busybox dd if=/dev/zero of=/pressure/file bs=1M count=48
            exit 62
        ')
    initial=$(docker exec "$pressure" /bin/busybox cat /sys/fs/cgroup/memory.max)
    echo "Docker initial memory.max $initial"
    if [ "$(id -u)" != 0 ] && [ ! -x /usr/lib/systemd/systemd ] && [ "$initial" = 805306368 ]; then
        # Rootless Docker 26 strips the initial limits on cgroupfs.
        # Confirm runb's default above, then use a real Task.Update.
        docker update --memory=32m --memory-swap=32m "$pressure"
    fi
    docker exec "$pressure" /bin/busybox touch /tmp/ready
    status=$(timeout 45 docker wait "$pressure")
    test "$status" = 137 || { echo "unexpected memory test exit $status"; exit 1; }
    docker rm "$pressure"
    test "$(read_server "$peer")" = second
    echo 'Docker OOM isolation checks passed'
    docker rm -f "$peer"
    echo 'Concurrent Docker sandbox checks passed'
    echo 'Docker default runtime and group checks passed'
    timeout 45 docker run --rm --network=none --read-only --tmpfs /work:mode=1777 local/busybox:demo \
        sh -ec '/bin/busybox touch /work/ok; ! /bin/busybox touch /tmp/must-fail'
    echo 'Docker read-only root and private tmpfs checks passed'
    status=0
    guest sh -c 'echo "guest pid $$"; exit 17' >/tmp/pid || status=$?
    cat /tmp/pid
    echo "exit $status"
    [ "$status" = 17 ]
    grep -qxF 'guest pid 1' /tmp/pid
    timeout 45 docker run --rm --runtime=runb-no-fuse --network=none local/busybox:demo sh -ec 'test ! -e /dev/fuse'
    guest sh -ec '
        test -c /dev/fuse
        exec 3<>/dev/fuse
        /bin/busybox mkdir /tmp/guest
        if /bin/busybox mount -i -t fuse -o fd=3,rootmode=40000,user_id=0,group_id=0 demo /tmp/guest; then exit 1; fi
        if /bin/busybox umount /tmp/guest; then exit 1; fi
        echo "guest FUSE device opened, stock profile refused mount"
    '
    # The Docker default profile filters mount. Use a narrow allowlist
    # for this static BusyBox probe. All capabilities stay dropped.
    cat >/tmp/fuse.json <<'EOF'
{"defaultAction":"SCMP_ACT_ERRNO","syscalls":[{"action":"SCMP_ACT_ALLOW","names":[
  "read","write","close","open","openat","stat","lstat","fstat","newfstatat","statx","access",
  "readlink","readlinkat","lseek","getcwd","getdents64","fcntl","dup","dup2","dup3","ioctl","pipe","pipe2",
  "mmap","mprotect","brk","munmap","arch_prctl","prlimit64","getrandom","rseq","futex",
  "rt_sigaction","rt_sigprocmask","rt_sigsuspend","rt_sigreturn","sigaltstack","set_tid_address","set_robust_list",
  "execve","clone","clone3","vfork","fork","wait4","exit","exit_group","getpid","getppid","getpgrp",
  "getuid","getgid","geteuid","getegid","getgroups","uname","mkdir","mkdirat","mount","umount2"
]}]}
EOF
    timeout 45 docker run --rm --network=none --cap-drop=ALL \
        --security-opt seccomp=/tmp/fuse.json local/busybox:demo sh -ec '
        exec 3<>/dev/fuse
        /bin/busybox mkdir /tmp/guest
        /bin/busybox mount -i -t fuse -o fd=3,rootmode=40000,user_id=0,group_id=0 demo /tmp/guest
        exchange() {
            expected=$1
            id=$2
            /bin/busybox dd bs=8192 count=1 of=/tmp/frame <&3 2>/dev/null
            set -- $(/bin/busybox od -An -tu4 -N16 /tmp/frame)
            echo "FUSE request $2 id $3"
            test "$2" = "$expected"
            test "$3" -eq "$((256 * id + expected))"
            /bin/busybox dd bs=8192 count=1 if="/fuse-probe/$id" >&3 2>/dev/null
        }
        exchange 26 1
        /bin/busybox head -c 5 /tmp/guest/data > /tmp/result &
        reader=$!
        exchange 1 2
        exchange 14 3
        exchange 3 4
        exchange 15 5
        exchange 25 6
        # FLUSH completes close. Reap the reader before the next shell
        # redirection so SIGCHLD cannot interrupt opening /dev/null.
        wait "$reader"
        exchange 18 7
        test "$(/bin/busybox cat /tmp/result)" = hello
        exec 3>&-
        echo "guest FUSE file read passed"'
    docker ps -aq >/tmp/tasks
    [ ! -s /tmp/tasks ]
    echo 'Docker checks passed'
"""


FINISH = r"""
)
if [ "$?" != 0 ]; then
    if [ -f /tmp/manager.log ]; then tail -15 /tmp/manager.log; fi
    tail -15 /tmp/daemon.log
fi
poweroff -f
"""


def fuse_probe(folder):
    """Replies for one file read by BusyBox. No guest compiler or libfuse."""
    folder.mkdir()
    init = bytearray(64)
    struct.pack_into("<IIIIHHI", init, 0, 7, 31, 4096, 0, 0, 0, 4096)
    entry = bytearray(128)
    struct.pack_into("<Q", entry, 0, 2)
    struct.pack_into("<QQ", entry, 40, 2, 5)
    struct.pack_into("<II", entry, 100, 0o100444, 1)
    attr = bytes(16) + entry[40:]
    replies = [init, entry, struct.pack("<QII", 42, 0, 0), attr, b"hello", b"", b""]
    for i, (op, body) in enumerate(zip([26, 1, 14, 3, 15, 25, 18], replies, strict=True), 1):
        (folder / str(i)).write_bytes(struct.pack("<IiQ", 16 + len(body), 0, 256 * i + op) + body)


def build_image(args, tmp):
    root = linux_vm.root_tree(args, tmp)
    subprocess.run(["cc", "-static", "-O2", "-pthread", "-o", root / "bin/credentials",
                    Path(__file__).with_name("docker_credentials.c")], timeout=30, check=True)
    (root / "etc/storage-driver").write_text(args.storage_driver)
    if args.notify_credentials:
        (root / "etc/notify-credentials").touch()
    modules = args.bridge_modules or Path("/lib/modules") / Path(args.kernel).name.removeprefix("vmlinuz-") / "kernel"
    with lzma.open(modules / "fs/overlayfs/overlay.ko.xz") as module:
        (root / "etc/overlay.ko").write_bytes(module.read())
    if args.bridge_modules:
        subprocess.run(["cc", "-static", "-O2", "-o", root / "bin/network",
                        Path(__file__).with_name("docker_network.c")], timeout=30, check=True)
        # Only the four signed modules from the matching Debian kernel
        # package. They load inside the disposable VM.
        for path in ("net/llc/llc", "net/802/stp", "net/bridge/bridge", "drivers/net/veth"):
            with lzma.open(args.bridge_modules / (path + ".ko.xz")) as module:
                (root / "etc" / (Path(path).name + ".ko")).write_bytes(module.read())
    fuse_probe(root / "etc/fuse-probe")
    (root / "etc/check-docker").write_text(CHECKS)
    shutil.copy(args.runtime, root / "bin/runb")
    binaries = ["docker", "dockerd", "containerd", "containerd-shim-runc-v2", "runc", "script"]
    if args.bridge_modules:
        binaries += ["dnsmasq", "ip", "nsenter"]
    if args.rootless:
        binaries += ["rootlesskit", "rootlesskit-docker-proxy", "docker-proxy", "newuidmap", "newgidmap"]
    if args.user_systemd:
        if not args.rootless:
            raise ValueError("--user-systemd requires --rootless")
        binaries += ["/usr/lib/systemd/systemd", "/usr/lib/systemd/systemd-executor"]
    for name in binaries:
        binary = shutil.which(name)
        if not binary:
            raise FileNotFoundError(f"missing {name} on PATH")
        target = root / name.lstrip("/") if name.startswith("/") else root / "usr/bin" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(binary, target)
        target.chmod(0o755)
        libs = subprocess.run(["ldd", binary], capture_output=True, text=True, timeout=10)
        for path in re.findall(r"(/\S+) \(0x", libs.stdout):
            dest = root / "lib/x86_64-linux-gnu" / Path(path).name
            shutil.copy(path, dest)
    return linux_vm.pack_image(root, tmp, SETUP + (ROOTLESS if args.rootless else ROOTFUL) + FINISH)


def main():
    parser = linux_vm.parser_for(__doc__)
    parser.add_argument("--bridge-modules", type=Path, help="matching Debian modules directory ending in /kernel")
    parser.add_argument("--rootless", action="store_true", help="run the daemon and client as UID 1000 with RootlessKit")
    parser.add_argument("--user-systemd", action="store_true", help="run a systemd user manager for rootless Docker")
    parser.add_argument("--storage-driver", choices=("vfs", "overlay2"), default="vfs")
    parser.add_argument("--notify-credentials", action="store_true",
                        help="run only the credential suite on the notify backend")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        image = build_image(args, Path(directory))
        if "Docker checks passed" not in linux_vm.boot(args, image, memory="1536M", timeout=480):
            raise RuntimeError("Docker guest output, status or cleanup check failed")


if __name__ == "__main__":
    main()
