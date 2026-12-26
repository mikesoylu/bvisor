# Run systemd and Docker inside bVisor

`runb --system` boots a **trusted** Linux system as a regular host user. systemd runs as PID 1. Docker runs inside that system with its own socket, containerd, images, volumes and networks. Guest root maps to your login on the host. The runtime needs neither KVM nor a host Docker socket.

Use the [ordinary profile](SECURITY.md#default-protections) for applications that do not need to manage services and containers. System mode runs systemd and Docker without Linux `SYS_ADMIN` or `NET_ADMIN` in the guest. Blood handles namespace and mount requests through [dedicated workers](SECURITY.md#rootless-system-containers). All services and inner containers share one trust domain.

## Prepare a guest

Start with the [normal host requirements](ARCHITECTURE.md#build-and-try-it), plus the following.

* Use a non-root Linux login with a systemd user manager or a [delegated cgroup v2 parent](ARCHITECTURE.md#resources-and-inspection) with CPU, memory and PID controllers.
* Install util-linux with `unshare --map-auto`, and `newuidmap` and `newgidmap` from `uidmap`. Your login needs a contiguous allocation of at least 65,535 subordinate IDs in each of `/etc/subuid` and `/etc/subgid`. A standard 65,536-ID allocation works.
* Use a dedicated rootfs with systemd, D-Bus and an enabled Docker service. The examples were tested on Debian 13 amd64 with Docker 26.1.5 and kernel 6.12. Use an empty `/etc/machine-id` in a reusable image.

From a source checkout, the [fixture builder](tests/system_rootfs.sh) can prepare this tree using an existing Docker engine with runc. It installs packages in a temporary container, exports files with mapped ownership and removes the temporary container.

```sh
bundle=$(mktemp -d)
bash tests/system_rootfs.sh "$bundle/rootfs"
runb --system spec --bundle "$bundle"
```

To use your own image, unpack a trusted rootfs tar **as the same login** into a new directory in place of the builder step.

```sh
mkdir "$bundle/rootfs"
unshare --map-root-user --map-auto --mount --fork \
  tar --numeric-owner -xpf rootfs.tar -C "$bundle/rootfs"
```

Configure Docker in the guest's `/etc/docker/daemon.json`. The builder already writes these settings.

```json
{"iptables":false,"ip6tables":false,"storage-driver":"overlay2"}
```

The generated spec gives `/var/lib/docker` a separate tmpfs for overlay2. Keep this mount when using overlay2. The guest root has a disposable memory layer. **Stopping the sandbox discards all changes**, including Docker images and named volumes. A Docker service restart within the same sandbox preserves that data.

## Boot and run a container

The default is offline. Add `--network=sandbox` at launch to pull public images. This requires a usable host `/dev/net/tun` and a reachable public nameserver in the guest's `/etc/resolv.conf`. The example builder sets `1.1.1.1`.

```sh
runb --system --network=sandbox run --bundle "$bundle" --detach lab
runb exec lab sh -ec 'timeout 30 sh -c "until test -S /run/systemd/private; do sleep 0.1; done"
  systemctl is-system-running --wait'
runb exec lab systemctl is-active docker
runb exec lab docker run --rm hello-world
runb exec lab docker run --rm --memory 64m --pids-limit 12 alpine id
```

Use `--system` only on `spec`, `run`, `create` or `do`. Control commands use the existing container's policy. You can pass a different command after `spec --bundle "$bundle" --` or launch one directly with `runb --system do --root "$bundle/rootfs" /bin/sh`. To use a predelegated hierarchy, place `--cgroup-root DIR` before `run` or `create`.

The inner Docker bridge can route IPv4 TCP and UDP through the sandbox relay. Inner `--network=host` refers to the system guest. Docker runs without `NET_ADMIN`. Blood handles the bridge, virtual Ethernet pairs, interface addresses, routes and selected network settings that Docker uses. The supported operations cover the default IPv4 bridge and a separate Docker bridge with one container interface named `eth0`. Arbitrary netlink commands, Docker firewall rules, port publishing to the physical host, external network helpers and host loopback access are outside this profile. Treat the inner containers as one trust domain.

Blood tracks up to 256 active or pending private networks. A new socket uses the calling thread's network, and existing sockets keep theirs across namespace changes. Socket creation in a private network and route socket creation require matching real, effective, saved and filesystem IDs and at most 512 supplementary groups. Read the interface list from `/proc/net/dev` and IPv4 routes from `/proc/net/route`.

An inner container's first process sees PID 1. Run `docker exec NAME ps` in an image with BusyBox to inspect processes in that view. Other PIDs can have gaps. Blood supports up to 256 active or pending PID namespaces. A PID namespace change through `unshare` or `setns` applies to future children. Mount a fresh procfs in the child for a private process list.

Run `docker run --rm -it alpine /bin/sh` inside the system guest for an interactive shell. Blood translates the foreground process group and session for the terminal. Use `--pid=container:NAME` to share a container’s process list. Inner `--pid=host` shares the system guest’s process list, including systemd and dockerd. Use it only for services that need that visibility.

Use individual positive PIDs for signals. Group and broadcast signals, complete shell job control, full procfs traversal and Linux orphan adoption semantics are outside this implementation. Some interfaces can still reveal the surrounding system guest. The [security guide](SECURITY.md#rootless-system-containers) describes the limits.

Docker's `--hostname` follows the container's UTS namespace, including during `docker exec`. Blood tracks UTS membership, stores the hostname and domain name and answers `uname` and the corresponding proc file lookups. A system guest can have up to 256 active or pending private UTS namespaces. After the last member leaves, Blood retains the 64 most recently vacated name records for processes that rejoin through saved handles. Rejoining an older empty namespace starts with the system guest's names.

A nested Docker container sees its own cgroup as `0::/` in `/proc/self/cgroup` and its limits under `/sys/fs/cgroup`. Blood supports up to 256 private cgroup namespaces. It snapshots canonical proc membership files at open time. Create a namespace from a cgroup with a UTF-8 path free of newlines. A pidfd `setns` can join UTS, IPC, network and cgroup namespaces together. Use separate calls for other namespace types.

System V queues, semaphores and shared memory follow the caller's IPC namespace. Services can reuse the same key in separate Docker containers. A sandbox supports 256 active or pending private IPC namespaces. All namespaces share a budget of 256 queues, 256 semaphore sets and 256 shared memory segments. Segment sizes round up to 4 KiB and together cannot exceed the sandbox memory limit. You can change permissions with `IPC_SET` while preserving the original owner and group. Remove unused objects with `IPC_RMID` before discarding an IPC namespace. Otherwise they continue to count against the budget until the sandbox stops.

POSIX queues use a single name of up to 255 bytes. Opening and unlinking a queue requires matching real, effective, saved and filesystem IDs and up to 512 supplementary groups. Open descriptors continue working after a namespace change or unlink.

Blood supports up to 256 active or pending private mount namespaces. Creating one preserves the current directory. Joining one with `setns` starts at `/`. Read the current mount list through `/proc/mounts` or `/proc/self/mountinfo`. An open table continues to follow that namespace when you rewind it.

Use a normal amd64 syscall instruction, leave a free descriptor and allow `openat`, `fchdir`, `close` and `chroot` through any additional filters during a mount namespace change. The [root switch](SECURITY.md#rootless-system-containers) requires `SYS_CHROOT` and a writable stack. Failure after the switch begins terminates the process.

Blood handles filesystem contexts for tmpfs, mqueue and cgroup2. It supports bind mounts, moves, additive bind remounts and ordinary or lazy unmounts. Use a real mount point for unmounting. The final component cannot be a symlink. Set propagation through legacy `mount` with one mode at a time. The [mount workers](SECURITY.md#rootless-system-containers) reject filesystem reconfiguration, ID mapping, forced unmount and expiry.

Use `fsmount` with `FSMOUNT_CLOEXEC`, or `open_tree` with `OPEN_TREE_CLONE`, to prepare a detached mount. Its bVisor handle works with `move_mount`, `mount_setattr` and other mount operations. It supports duplication and inheritance. It appears as a socket, so attach the tree before using it for regular directory operations such as `openat`. Up to 128 live handles can coexist in a system sandbox.

Legacy `mount` supports tmpfs, ramfs, private devpts, proc, mqueue, cgroup2 and the synthetic read-only sysfs. Use `nosuid,nodev,noexec` for proc, mqueue and cgroup2. OverlayFS requires absolute paths under the dedicated `/var/lib/docker` tmpfs, one upper directory, a work directory and up to 125 lower layers. It always uses `userxattr`. Other types and unsupported options fail.

For `pivot_root`, first create a private mount namespace. Use the new root itself or one directory immediately below it as the old root's destination. The runtime blocks root switches in the system's original mount namespace.

## Stop and inspect

```sh
runb exec lab systemctl --failed
runb exec lab journalctl -u docker --no-pager -n 20
runb exec lab systemctl poweroff
runb wait lab
runb delete lab
```

Use `runb delete --force lab` if init fails. A boot message about setting `RLIMIT_CORE` can occur because the runtime keeps the core file limit at zero. Check `systemctl is-system-running` for the actual startup result.

System mode requires the default systrap platform. It rejects host binds, hooks, descriptor donation, custom OCI capabilities, additional path masks, shared sandboxes and checkpoint operations. The outer exec command accepts a command in the existing namespaces. Run services as other UIDs with `systemd-run --wait --pipe --uid=nobody id` or use Docker's `--user` inside the guest.

## Verify

Run the [acceptance test](tests/system_container.py) as your unprivileged login with the prepared rootfs. It uses Debian's perl-base to check mount operations, PID visibility, signal targets, reaper lifetime and irreversible permission drops. From the host it checks the credentials of PID 1, dockerd, the workers and two nested containers, including one launched with `--cap-drop ALL`.

The test sends a timer signal during a root switch and checks that the switch executes exactly once. It starts a service as nobody, launches a container with `--user 123:456` and exercises Docker networks, hostnames, resource limits, interactive terminals, read-only roots and volumes with a writable tmpfs. It also checks restart, shutdown, cleanup and a second boot. Set `RB_CGROUP_ROOT` to a dedicated delegated parent to test direct subtree cleanup, including leftover groups with non-UTF-8 names. The optional online test pulls public images and fetches a file over HTTPS from inside an Alpine container.

```sh
python3 -B tests/system_container.py "$bundle/rootfs" --runtime ./runb
python3 -B tests/system_container.py "$bundle/rootfs" --runtime ./runb --online
```
