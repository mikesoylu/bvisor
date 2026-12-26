# Run systemd and Docker inside bVisor

Boot a **trusted systemd image** as a regular host user. systemd runs as PID 1. Docker runs inside that system with its own socket, containerd, images, volumes and networks. Guest root maps to your login on the host. The runtime needs neither KVM nor a host Docker socket.

Keep systemd, Docker, runc and access to the Docker API under your control. Each nested workload gets its own user, PID, mount, IPC, UTS, network and cgroup namespaces. Blood [checks the boundary](SECURITY.md#rootless-system-containers) before the image starts and on each `docker exec`. The runtime remains experimental.

## Prepare a guest

Start with the [normal host requirements](ARCHITECTURE.md#build-and-try-it), plus the following.

* Use a non-root Linux login with a systemd user manager or a [delegated cgroup v2 parent](ARCHITECTURE.md#resources-and-inspection) with CPU, memory and PID controllers.
* Install util-linux with `unshare --map-auto`, and `newuidmap` and `newgidmap` from `uidmap`. Your login needs a contiguous allocation of at least 65,535 subordinate IDs in each of `/etc/subuid` and `/etc/subgid`. A standard 65,536-ID allocation works.
* Use a dedicated rootfs with systemd, D-Bus and an enabled Docker service. The examples were tested on Debian 13 amd64 with Docker 26.1.5 and kernel 6.12. Use an empty `/etc/machine-id` in a reusable image.

From a source checkout, the [fixture builder](tests/system_rootfs.sh) can prepare this tree using an existing Docker engine with runc. It installs packages in a temporary container, exports files with mapped ownership and removes the temporary container.

```sh
bundle=$(mktemp -d)
bash tests/system_rootfs.sh "$bundle/rootfs"
runb spec --bundle "$bundle" -- /sbin/init
```

To use your own image, unpack a trusted rootfs tar **as the same login** into a new directory in place of the builder step.

```sh
mkdir "$bundle/rootfs"
unshare --map-root-user --map-auto --mount --fork \
  tar --numeric-owner -xpf rootfs.tar -C "$bundle/rootfs"
```

Configure Docker in the guest's `/etc/docker/daemon.json`. The builder already writes these settings.

```json
{"iptables":false,"ip6tables":false,"storage-driver":"overlay2","log-driver":"json-file","log-opts":{"max-size":"4m","max-file":"2"}}
```

The fixture enables [Docker log rotation](https://docs.docker.com/engine/logging/drivers/json-file/) with two 4 MiB files per container. Logs are written by Docker and consume controller storage, even when a workload has a memory limit. Keep rotation enabled and restrict who can change the log driver or mount shared data.

The generated spec gives `/var/lib/docker` a separate tmpfs for overlay2. Keep this mount when using overlay2. The guest root has a disposable memory layer. **Stopping the sandbox discards all changes**, including Docker images and named volumes. A Docker service restart within the same sandbox preserves that data.

## Boot and run a container

The default is offline. Add `--network=sandbox` at launch to pull public images. This requires a usable host `/dev/net/tun` and a reachable public nameserver in the guest's `/etc/resolv.conf`. The example builder sets `1.1.1.1`.

```sh
runb --network=sandbox run --bundle "$bundle" --detach lab /sbin/init
runb exec lab sh -ec 'timeout 30 sh -c "until test -S /run/systemd/private; do sleep 0.1; done"
  systemctl is-system-running --wait'
runb exec lab systemctl is-active docker
runb exec lab docker run --rm hello-world
runb exec lab docker run --rm --memory 64m --pids-limit 12 alpine id
```

Name the init executable on the command line for both `spec` and `run` or `create`. The operator's command must match the bundle exactly. Supported paths are `/sbin/init`, `/lib/systemd/systemd` and `/usr/lib/systemd/systemd`. The OCI entrypoint alone cannot grant service management rights. For a foreground boot without a bundle, use `runb do --root "$bundle/rootfs" /sbin/init`. To use a predelegated hierarchy, place `--cgroup-root DIR` before the command.

The inner Docker bridge can route IPv4 TCP and UDP through the sandbox relay. Docker runs without `NET_ADMIN`. Blood handles the bridge, virtual Ethernet pairs, interface addresses, routes and selected network settings. The supported operations cover the default IPv4 bridge and a separate Docker bridge with one container interface named `eth0`. Arbitrary netlink commands, Docker firewall rules, port publishing to the physical host, external network helpers and host loopback access are outside this profile. Choose an RFC 1918 IPv4 subnet. Blood isolates bridge ports and blocks direct connections to peers and other private addresses, including across different bridges. Loopback is private to each workload. Use `--network none` for offline workloads.

Blood tracks up to 256 active or pending private networks. A new socket uses the calling thread's network, and existing sockets keep theirs across namespace changes. Socket creation in a private network and route socket creation require matching real, effective, saved and filesystem IDs and at most 512 supplementary groups. Read the interface list from `/proc/net/dev` and IPv4 routes from `/proc/net/route`.

Run `docker run --rm -it alpine /bin/sh` inside the system guest for an interactive shell. The first process is PID 1. Linux handles the private procfs, signals, orphan adoption and terminal process groups. `docker exec NAME ps` shows that container's processes. Blood tracks up to 256 active or pending PID namespaces.

Use the default private namespaces. Sharing the controller's PID, IPC, UTS or network namespace or joining a sibling's PID, IPC or network namespace is unsupported. Even with `--cgroupns=host` the workload keeps a private cgroup namespace and a read-only cgroup mount. The controller can still manage every workload. Protect its Docker socket and avoid sharing writable volumes between tenants.

Blood applies [per-workload budgets](src/nested_resources.blood) before it starts the image. Use Docker's `--memory`, `--pids-limit` and `--cpus` to request smaller limits. An unlimited memory or task setting, or one at least as large as the parent, gets one eighth of the parent with a ceiling of 1 GiB or 256 tasks. CPU time is capped at half the parent's quota per equivalent period. The runtime rejects launches whose combined memory or task reservations would exceed three quarters of the parent. The remaining quarter gives the controller room to operate.

Each workload has a private boot ID and its own resource counters. Its `/proc` mount uses `subset=pid`. Blood provides selected global filenames such as `/proc/meminfo` and `/proc/net/dev` from the workload's cgroup and network. The default directory listing shows processes and their aliases. Some synthetic files can be opened by name even though they are absent from the listing. The cgroup hierarchy is read-only in the workload. Changing limits through the trusted controller after launch can override these protections. Budget separately for image data, logs, and any shared volume.

Docker's `--hostname` follows the container's UTS namespace, including during `docker exec`. Blood tracks UTS membership, stores the hostname and domain name and answers `uname` and the corresponding proc file lookups. A system guest can have up to 256 active or pending private UTS namespaces. After the last member leaves, Blood retains the 64 most recently vacated name records for processes that rejoin through saved handles. Rejoining an older empty namespace starts with the system guest's names.

A nested Docker container sees its own cgroup as `0::/` in `/proc/self/cgroup` and its limits under `/sys/fs/cgroup`. Blood supports up to 256 private cgroup namespaces. It snapshots canonical proc membership files at open time. Create a namespace from a cgroup with a UTF-8 path free of newlines. A pidfd `setns` can join UTS, IPC, network and cgroup namespaces together. Use separate calls for other namespace types.

System V queues, semaphores and shared memory follow the caller's IPC namespace. Services can reuse the same key in separate Docker containers. A sandbox supports 256 active or pending private IPC namespaces. Each Docker workload has 32 slots of each type with independent numeric IDs. The supervisor also has an overall ceiling of 256 objects of each type. Segment sizes round up to 4 KiB and together cannot exceed the workload's memory limit. Linux native AIO emulation allows each workload up to eight contexts sharing 4,096 completion slots and 16 pending polls. The entire supervisor supports 64 contexts, 16,384 slots and 128 pending polls. You can change permissions with `IPC_SET` while preserving the original owner and group. Blood releases a Docker workload's queues, semaphore sets and segments when its last member exits. Use `IPC_RMID` for earlier removal or for IPC namespaces created by controller services.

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

Booting init requires the default systrap platform. The runtime rejects host binds, hooks, descriptor donation, custom OCI capabilities, additional path masks, shared sandboxes and checkpoint operations. The outer exec command accepts a command in the existing controller namespace. Use `docker exec` for a workload.

## Verify

Run the [acceptance test](tests/system_container.py) as your unprivileged login with the prepared rootfs. It uses Debian's perl-base to check mount operations, PID visibility, signal targets, reaper lifetime and irreversible permission drops. From the host it checks the credentials of PID 1, dockerd, the workers and two nested containers, including one launched with `--cap-drop ALL`.

The test starts three workloads concurrently and checks their private roots. Add `--stress` to reuse four names over 12 rounds of concurrent starts, execs and removals while a fifth container stays live. The test restarts that container under the same Docker ID and checks for a fresh boot ID and an empty IPC namespace.

Two live containers reuse the same socket names, netlink ports, IPC keys and FUSE mount paths. The test checks that the runtime rejects requests over budget and that an OOM kill in a small container leaves both peers running. Attempts to launch privileged processes and join peer namespaces must fail.

The test sends a timer signal during a root switch and again during a lazy unmount. It checks that each operation executes exactly once. It also verifies that only the owner can detach a virtual FUSE mount and that a peer's mount at the same path stays live. It starts a service as nobody, launches a container with `--user 123:456` and exercises Docker networks, hostnames, resource limits, interactive terminals, read-only roots and volumes with a writable tmpfs. It also checks restart, shutdown, cleanup and a second boot. Set `RB_CGROUP_ROOT` to a dedicated delegated parent to test direct subtree cleanup, including leftover groups with non-UTF-8 names. The optional online test pulls public images and fetches a file over HTTPS from inside an Alpine container.

If your SSH session sits outside the user manager's cgroup and you choose an explicit delegation below that manager, start the test with `systemd-run --user --scope python3 ...`. This places the launcher under the same user manager so it can move its own processes. The default automatic setup works directly from SSH.

```sh
python3 -B tests/system_container.py "$bundle/rootfs" --runtime ./runb
python3 -B tests/system_container.py "$bundle/rootfs" --runtime ./runb --online --stress
```
