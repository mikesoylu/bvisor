# bVisor architecture and reference

[Quickstart](README.md) · [Compatibility](COMPATIBILITY.md) · [Security model](SECURITY.md)

An experimental Linux/amd64 OCI runtime written in [Blood](https://github.com/anomalyco/blood). The runtime, containerd shim, syscall supervisor, filesystem worker, policy compiler, packet processing, control protocol and CLI live in this package. The executable uses libc and Linux system calls. It does not load or invoke runsc. Python is used for tests, benchmarks and regenerating the dispatcher source map.

**Use trusted bundles and runtime configuration.** [Default protections](SECURITY.md#default-protections) apply to standalone and Docker workloads. Most guest system calls execute directly on Linux. Isolation is experimental, with no independent security audit or OCI conformance certification. Keep hostile tenants behind an additional isolation boundary.

## Build and try it

The tested environment uses Blood 0.0.19, Linux 6.12 on x86-64 and glibc 2.41. Run as a regular user. Provide a systemd user manager or a [cgroup v2 delegation](#resources-and-inspection) with CPU, memory and PID controllers. The runtime requires Linux 6.11 or newer for [PROCMAP_QUERY](https://docs.kernel.org/filesystems/proc.html), [Landlock](https://docs.kernel.org/6.12/userspace-api/landlock.html) ABI 5 or newer, and support for PID-only procfs mounts. The host must allow unprivileged user, mount, UTS, network, cgroup, IPC and PID namespaces, private procfs mounts, pidfds, openat2, mount_setattr, unique mount IDs, [statmount](https://man7.org/linux/man-pages/man2/statmount.2.html), [listmount](https://man7.org/linux/man-pages/man2/listmount.2.html), process_vm_readv, process_vm_writev and seccomp user notifications with atomic descriptor injection. Outer container policies or host AppArmor settings can disable these operations. A failed namespace setup aborts launch. Default launches require ptrace access to the supervisor’s own child. Process checkpointing also needs executable memfds, [kcmp](https://man7.org/linux/man-pages/man2/kcmp.2.html), [pidfd_getfd](https://man7.org/linux/man-pages/man2/pidfd_getfd.2.html) and a kernel built with `CONFIG_CHECKPOINT_RESTORE`.

```sh
blood check
blood test
blood lint
blood build --release -o runb

./runb do /bin/sh -ec 'uname -r; echo hello | cat'
./runb do --env NAME=Blood --cwd /tmp /bin/sh -c 'echo "$NAME in $PWD"'
./runb flags
./runb help syscalls
```

With the default `do` root, the runtime projects the host's `/usr`, `/bin`, `/sbin`, `/lib` and `/lib64` read-only when present. It creates a writable private `/tmp`, a minimal private `/etc` and fresh virtual mounts. The generated configuration supplies local user, group, hostname and hosts entries, with an empty resolver configuration. For commands such as `awk` and `cc`, [the projection](src/namespace.blood) recreates selected `/etc/alternatives` links to binaries already visible under `/bin` or `/usr/bin`. Applications that need a DNS server, CA bundle or other system configuration should use their own rootfs or explicit mounts.

Use `do --root DIR` for your own read-only root or `--volume SRC:DST[:rw]` to bind a specific host path. A writable bind changes the host by default. Use `--overlay2=all:memory` before `do` for private changes. If inherited supplementary groups must be empty, pass the global `--require-empty-groups` option. On most unprivileged accounts with group memberships, this rejects launch.

For a minimal filesystem built from an empty tmpfs, try this on a system with the listed directories.

```sh
./runb bwrap --ro-bind /bin /bin --ro-bind /usr /usr \
  --ro-bind /lib /lib --ro-bind /lib64 /lib64 --proc /proc --dev /dev \
  --tmpfs /tmp --dir /work --chdir /work --clearenv --setenv HELLO world \
  -- /bin/sh -c 'echo "$HELLO in $PWD"'
```

`runb bwrap --help` lists the supported Bubblewrap options. Invoking a symlink named `bwrap` selects the same command. `--version` identifies the partial implementation. The process starts with PATH and TERM, supports explicit environment changes and always creates private namespaces. A read-only bind of `/` onto `/` selects the same system directory projection as `do`. The program runs as PID 1, including with `--as-pid-1`. `--cap-drop` accepts `ALL` or a Linux capability name. All capabilities are dropped in every case. Requests to add capabilities fail. With `--die-with-parent`, the supervisor [monitors pidfds](https://man7.org/linux/man-pages/man2/pidfd_open.2.html) for both the launcher and its parent. Exit of either process causes the supervisor to kill guest PID 1. Killing the launcher abruptly can leave stopped state for `delete --force` to remove.

For example, `./runb bwrap --ro-bind / / --ro-bind "$PWD" /project -- pwd` prints `/project`. The launcher translates the current directory or an explicit `--chdir` using the first matching bind source, including a relative source. Matching uses whole path components and does not resolve symlink aliases. Host `/` is excluded from translation. An unmatched launcher directory defaults to guest `/`. An unmatched absolute `--chdir` names a guest directory. For custom `--uid` or `--gid`, include `--unshare-user` or `--unshare-all`.

### Rootless system containers

The [system container guide](SYSTEM_CONTAINERS.md) covers creating a bundle, starting systemd and running Docker inside it. This mode is separate from using runb as the [runtime for a host Docker engine](#docker-configuration).

The [system profile](src/system_container.blood) starts with a mapped login namespace, then gives the supervisor and the workload separate levels of authority. After staging mounts and detaching the old root, init enters a child user namespace and creates private mount, cgroup, IPC, UTS and network namespaces. It mounts cgroup v2 from inside the delegated subtree and brings up loopback. The supervisor pins the namespace descriptors before opening the startup gate. For later execs the [launcher](src/exec_launcher.blood) joins those namespaces using the pinned descriptors. A guest cannot substitute a path to another namespace.

In system mode, [System V IPC objects](src/system_ipc.blood) record the IPC namespace and the creating thread's effective IDs. Each operation checks namespace membership before applying the object's permissions. A service can change its credentials without inheriting the privileges of PID 1. The [group check](https://github.com/torvalds/linux/blob/v6.12/kernel/groups.c#L215-L222) requires a complete group list. The ordinary application profile keeps its single IPC domain and checkpoint format.

[System V shared memory](src/system_shm.blood) uses Blood keys, sequence numbers, permissions and accounting in system mode. An unprivileged worker creates an anonymous segment with mode 000. Blood sets its owner and permissions only after checking the backing ID against pending attachments. For `shmat`, the tracer checks the thread's membership and access, substitutes the backing ID for the call and restores the original argument at syscall exit. Reads and writes to the mapping need no supervisor calls. On removal, existing attachments survive until Linux releases the last mapping. [Semaphore undo lists](src/system_undo.blood) follow `CLONE_SYSVSEM` across thread groups. The last owner releases its adjustments on exit, IPC namespace change or a successful undo list unshare.

In system containers, [POSIX queue lookup](src/system_mqueue.blood) copies a byte name and optional queue attributes once. A worker opens or unlinks the queue in the selected namespace. The supervisor installs an opened descriptor with close-on-exec. Sending, receiving and polling use that descriptor directly, including after the caller switches IPC namespaces. Application containers retain their existing native queue path.

For Docker, the [launch gate](src/nested_launch.blood) creates Linux user, PID, mount, UTS, IPC, network and cgroup namespaces together. The [map writer](src/nested_maps.blood) maps only the delegated range. The tracer restores the restricted capability ceiling before runc resumes. [Nested exec](src/nested_join.blood) validates the target namespace tuple, then joins via the reaper's pidfd. [Checks at exec](src/nested_boundary.blood) require a private root, the original Docker cgroup leaf and matching pinned namespaces. No workload receives the controller's virtual administration rights.

[Blood tracks administration rights](src/system_rights.blood) per thread. The system launcher seeds the initial grant. Fork copies the grant and exec preserves drops. A service can inspect the virtual `SYS_ADMIN` bit with `capget` and `PR_CAPBSET_READ`. The tracer checks explicit thread IDs in nested `capset` calls against the caller and translates a matching ID to Linux's self selector. It removes the virtual bit from requests to Linux and commits capability changes only after the kernel accepts the real changes. Guest processes have `no_new_privs` and a Linux capability ceiling of `0x405fb`. Check the real sets in `/proc/PID/status`.

The trusted service manager can also request individual namespace operations. The [namespace handler](src/system_membership.blood) strips managed flags, reserves identities and commits [new memberships](src/system_uts.blood) after success. The [PID handler](src/system_pid.blood) tracks the thread's own namespace and the one selected for its next child. These virtual splits are confined to the controller. The [cgroup handler](src/system_cgroup.blood) roots each virtual cgroup namespace at the caller's cgroup.

Each Docker container gets a [PID-only procfs](src/system_trees.blood) mounted for its own Linux PID namespace. Before releasing PID 1 and each new `docker exec` task, Blood checks the device against the procfs it created and checks the read-only cgroup mount. [Resource admission](src/nested_resources.blood) assigns a boot ID and a bounded cgroup budget to that namespace. The supervisor pins the reaper for failure handling. A fresh `docker exec` uses the same reservation. The last tracked exit releases it alongside the private IPC, keyring and FUSE state.

The [virtual resource files](src/vfs.blood) and `sysinfo` use the workload's leaf and boot time. [Load sampling](src/load.blood) translates only that workload's TIDs through its pinned namespace. Relative network lookups start from the workload's own procfs. The Docker controller's environment and checkpoint notifications are unavailable to workloads. Controller services using a virtual PID view get an empty procfs with [visible process directories](src/system_pid_list.blood), [selected per-process files](src/system_pid_proc.blood) and namespace links. A pending [runc FIFO open](src/system_pid_fifo.blood) yields to the rest of the supervisor so the reader can run on the same listener.

[System sockets](src/system_socket.blood) select the thread's network at creation. The initial guest network handles ordinary socket creation directly. For private networks and route sockets, Blood gives a [worker child](src/system_actor.blood) a verified namespace, a copy of the caller's IDs and groups and a private reply socket. The child drops all capabilities. It accepts only scalar socket requests. Blood reuses one such child while the namespace and credentials match. A switch to another identity or the last member leaving a private network closes its channel. Established connections keep their network and avoid the worker on data transfer. The [network reader](src/system_netview.blood) opens allowed proc records in the selected namespace.

Linux handles process groups, sessions and foreground terminal operations directly for nested Docker shells. For controller services with virtual PID views, Blood [translates group and session IDs](src/system_pid_tty.blood). Linux checks terminal ownership and session membership.

The [mount namespace worker](src/system_mount_view.blood) copies the selected tree and returns its identity, root and working directory. The [tracer](src/system_root_switch.blood) installs those directories using a fixed sequence of calls under the task's own credentials. Joining an existing namespace resets both directories to the selected root. Ordinary path traversal still runs in Linux. The worker also selects a live mount table for proc readers. This lets systemd rewind the same descriptor as it sets up each unit.

The [Blood mount handlers](src/system_mounts.blood) translate bind, move, remount and propagation requests into operations on pinned handles. For [new filesystems](src/system_trees.blood), Blood copies the options, validates the requested type and prepares a detached mount. The move worker enters the caller's verified namespace and attaches it. For a read-only sysfs request, Blood checks the source against the synthetic `/sys` pinned before init and binds that tree without the parent's cgroup mount. No guest `mount(2)` call resumes in Linux. For `pivot_root` and `umount2` with `MNT_DETACH`, the tracer holds the caller at syscall entry until the worker returns. A signal cannot replay the root switch or detach the old root twice. Blood handles a matching virtual FUSE detach within the caller's workload. Regular FUSE unmounts can wait asynchronously for pending release replies.

[Detached handles](src/system_handles.blood) let an application prepare a tree and apply attributes before attaching it. The supervisor tracks the socket cookie and polls the peer for the final close. A native mount descriptor stays private throughout. Plain `open_tree` without cloning still returns a Linux `O_PATH` descriptor.

The [filesystem workers](src/system_contexts.blood) use private Unix sockets. The namespace worker creates a fresh procfs and waits for its temporary creator to exit before the supervisor attaches it. It switches IPC or cgroup namespaces for mqueue and cgroup2. The [OverlayFS worker](src/system_layers.blood) configures each layer from a pinned directory inside the disposable Docker tmpfs. The supervisor's own filter blocks mount operations. See the [system profile](SECURITY.md#rootless-system-containers) for the privileges retained by individual workers and the limits of this design.

In system mode with sandbox networking the loader pins the TUN device before pivot, creates queues inside the final guest namespace and hands them to the confined relay. The [packet parser](src/packet.blood) accepts private IPv4 bridge sources only on this profile. Both source and destination distinguish flows and fragment queues. The host relay opens ordinary TCP or UDP sockets and directs replies back to the correct inner address. See the [security tradeoffs](SECURITY.md#rootless-system-containers).

### Release channels

The [release workflow](.github/workflows/release.yml) runs on pushes to `main` or `dev` that change files under `src/` or the root `Makefile`. It tests the package and installer, builds the Linux amd64 binary with Blood 0.0.19, and publishes `runb-linux-amd64` and `runb-linux-amd64.sha256`. Builds from `main` get a stable `main-<full commit SHA>` release. Builds from `dev` get a `dev-<full commit SHA>` prerelease. A later push that changes those build inputs supersedes a pending release. Documentation-only pushes leave it running. Use `runb --version` to identify an installed build.

The [installer](install.sh) puts `runb` in `$HOME/.local/bin` by default. To inspect it first or change the destination, use the following commands.

```sh
curl -fsSL https://raw.githubusercontent.com/mikesoylu/bvisor/main/install.sh -o install.sh
bash install.sh --help
bash install.sh --dir "$HOME/bin"
bash install.sh --dev --dir "$HOME/dev/bin"
```

To install a specific published commit, pass `--commit` and the full 40-character lowercase Git SHA. Include `--dev` for a prerelease. Finding the newest dev prerelease requires Python 3. The installer checks the checksum supplied with the binary and checks its reported channel and commit before replacing an existing installation. Both files come from the same GitHub release, so you must trust the publisher.

For a private repository, sign in with the GitHub CLI using an account with read access. The following command uses the CLI for both the script and the release assets.

```sh
gh api -H 'Accept: application/vnd.github.raw+json' 'repos/mikesoylu/bvisor/contents/install.sh?ref=main' | bash -s -- --gh
```

### Host administration

Use `./runb --host-settings=check do true` to [check this host](src/host_settings.blood) before launch. The check reports recommendations for virtual memory areas, user namespaces and transparent huge pages through the CLI warning logs. `check_mandatory` checks only user namespace settings. Both reject a known zero namespace limit or disabled unprivileged user namespaces for a non-root caller. Missing or unreadable controls are skipped. Namespace setup can still fail. The default is `ignore`. The runtime rejects `adjust` and `enforce` because they would change host settings.

`--enable-core-tags` requests [Linux core scheduling](https://docs.kernel.org/admin-guide/hw-vuln/core-scheduling.html) for the new supervisor and its descendants. The supervisor creates a fresh cookie and verifies it before starting workers or guest tasks. An unavailable kernel feature or a failed verification stops launch. This option is off by default. Core scheduling can add overhead and provides only partial protection against cross-thread side channels.

`./runb mitigate --dryrun` reads the kernel's [MDS status](https://docs.kernel.org/admin-guide/hw-vuln/mds.html) and reports the proposed change to simultaneous multithreading (SMT). Add `--reverse` to preview enabling SMT. **Without `--dryrun`, the command can change CPU availability and security settings for the entire host.** It requires root for changes and verifies the [sysfs control](https://github.com/torvalds/linux/blob/v6.12/Documentation/ABI/testing/sysfs-devices-system-cpu#L492-L513) afterward. Container launch never runs this command. Tests exercise only the decision logic and dry runs. The values a virtual machine reports can differ from the physical host.

### Guest FUSE

Guest FUSE is enabled by default. The [Blood client](src/guest_fuse.blood) implements the [Linux FUSE protocol](https://www.kernel.org/doc/html/latest/filesystems/fuse/fuse.html) over a private packet queue. One daemon per supervisor can open `/dev/fuse` and mount `fuse` or `fuse.<subtype>` on an empty directory it owns below `/tmp/` or `/mnt/`. The host can lack `/dev/fuse` entirely. Use `--fuse=false` to disable the device, including through [Docker configuration](#docker-configuration).

The [decoder](src/guest_fuse_worker.blood) runs as a capability-free process outside the guest PID namespace. The supervisor sends requests directly to the daemon. Replies go to the decoder, which passes a bounded result to the supervisor over a private socket. The request ID includes a format hint so the supervisor can send a request without consulting the decoder. It checks the entire ID and device session before accepting a result. Ordinary file I/O never goes through this process. See [the isolation boundary](SECURITY.md#guest-fuse).

The [default filter](src/guest_fuse_fds.blood) routes ordinary reads, writes and closes in slots 512 through 1023 to the supervisor. Outside that range the [file filter](src/file_position.blood) checks bounded transfers, including redirected standard streams on the default traced platforms. All-slot compatibility mode uses interruptible notifications, so more ordinary transfers stay in the calling thread. On the default traced platforms, [file tables](src/file_table.blood) also observe closes below 512. Application descriptor metadata, directory iteration and duplication have their own dispatch rules for all slots. A mounted guest filesystem receives name operations such as `mkdir`, `rename` and `unlink` through the listener. Guest FUSE mounts never reach the host mount implementation.

The supervisor looks for an unused slot within the caller’s current file limit. An ordinary descriptor in this range still works. The supervisor checks the socket cookie on a pinned description before treating it as a FUSE handle. `dup`, `F_DUPFD`, `F_DUPFD_CLOEXEC` and `fork` preserve shared file offsets. A full range returns `EMFILE`. If the initial descriptor limit is below 1024, the runtime automatically selects compatibility mode.

Use **`--fuse=compat`** for shell redirection of FUSE files, sending open files over Unix sockets, concurrent allocation near the descriptor limit or programs that need arbitrary descriptor numbers. It uses kernel-selected slots and intercepts descriptor I/O across the table. In default mode `dup2` and `dup3` of a virtual file outside the range return `EOPNOTSUPP`. A file received outside it by `SCM_RIGHTS` cannot be used for data I/O. The daemon’s packet endpoint can still be handed to a mount helper. See [placement limits](SECURITY.md#guest-fuse).

For a quick check, run `./runb do /bin/sh -ec 'test -c /dev/fuse; exec 3<>/dev/fuse; echo ready'`. To exercise JuiceFS with a disposable S3 server, put `juicefs`, `fusermount3`, `rclone` and the usual Linux command-line tools on PATH, then run the following from the repository.

```sh
make build
bash tests/juicefs.sh
bash tests/juicefs.sh --benchmark
python3 -B tests/fuse_overhead.py --mounted
./runb do python3 -ISB - --stress < tests/guest_fuse.py
```

The [test](tests/juicefs.sh) uses a delegated cgroup parent from the user systemd manager or `RB_CGROUP_ROOT`. It creates private user, mount, network and PID namespaces. It hides the host FUSE device, serves S3 on isolated loopback and formats a temporary JuiceFS volume using SQLite metadata. Only the test network is available to `--network=host` here. JuiceFS runs inside the sandbox with its disk cache disabled. The first guest creates, syncs, renames and reads a file, verifies symlink handling, permissions, timestamps, append and concurrent positional reads, then unmounts. A second guest starts a fresh daemon and verifies the entire file. The default payload is 10 MiB plus three bytes. The benchmark uses 128 MiB and five additional fresh mounts. Each timed interval covers opening the file, reading it and computing SHA-256 inside the guest. Launch and mount time are excluded. To compare two builds against the same data, set `RUNB_BASELINE=/path/to/older/runb` for `--benchmark`. The benchmark alternates the order of five pairs. The [ordinary I/O benchmark](tests/fuse_overhead.py) also accepts `--baseline`. Add `--mounted` to include a third condition with an idle guest mount. The test completes a FUSE attribute request before timing ordinary I/O.

On 2026-12-25, before decoder isolation, reading and hashing **128 MiB on guest JuiceFS** took **0.895 s** at the median with the new default, compared with 1.171 s for the previous build with `--fuse` enabled. That is a 23.6% reduction in elapsed time. Five alternating pairs used JuiceFS 1.4.2, the same SQLite volume and a loopback S3 server running rclone 1.76.1. Times ranged from 0.810 to 0.947 s for the new build and 0.955 to 1.292 s for the previous one. All ten SHA-256 digests matched. The host FUSE device was hidden. The local release binaries had SHA-256 prefixes `bb3a851d` (previous) and `43191d59` (new).

The [ordinary I/O benchmark](tests/fuse_overhead.py) compared two historical Linux/amd64 releases when the FUSE fast path shipped. These measurements predate the application file worker. Each cell shows the median time per iteration over 15 runs of 4,096 iterations in Python, excluding interpreter startup. Reads use `/dev/zero`, writes and open/close use `/dev/null`, and stat uses `/bin/sh`. The previous build required `--fuse` to enable the device. The mounted columns use an idle guest daemon. None of the timed files lives on the mount.

| Operation | Previous, enabled | Previous, mounted | New, disabled | New default | New, mounted |
| --- | ---: | ---: | ---: | ---: | ---: |
| 4 KiB read | 7.90 µs | 15.67 µs | 1.30 µs | 1.19 µs | 1.27 µs |
| 4 KiB write | 7.81 µs | 15.34 µs | 1.02 µs | 1.00 µs | 1.03 µs |
| 4 KiB readv | 8.58 µs | 15.43 µs | 1.32 µs | 1.27 µs | 1.29 µs |
| 4 KiB writev | 7.64 µs | 15.84 µs | 1.11 µs | 1.18 µs | 1.20 µs |
| 128 KiB readv | 17.42 µs | 23.16 µs | 9.05 µs | 8.66 µs | 8.69 µs |
| stat | 12.76 µs | 13.10 µs | 12.71 µs | 12.66 µs | 13.26 µs |
| open and close | 21.45 µs | 30.57 µs | 14.63 µs | 15.11 µs | 15.24 µs |

The [coverage test](tests/integration.py) checks where ordinary reads go during a live mount. Direct and standalone proxy mounts route one to 1,024 buffers through the [vector handler](src/file_position.blood) for eligible slots above standard I/O. The [wide vector tests](tests/file_wide.py) cover the [Linux iovec limit](https://man7.org/linux/man-pages/man2/readv.2.html), overlapping destinations, a partial fault and a transfer across the 64 KiB boundary. Asynchronous queues keep their separate 64-vector limit. The same VFS also checks bounded scalar transfers on ordinary descriptors.

On the same host, `runb do /bin/true` took 16.11 ms with the new default, 17.10 ms with `--fuse=false`, and 17.48 ms with the previous default. These are medians of 32 launches per mode after four warmups, including startup and teardown. Both binaries and the state directory were on the same tmpfs.

For a filesystem already mounted on the host, use `runb do --volume /mnt/juicefs:/data /bin/ls /data`. This read-only bind is the setup used for the [three-runtime comparison](#three-way-runtime-comparison). Add `:rw` only when the guest should modify the host mount.

The [device](src/guest_fuse_device.blood) advertises [FUSE 7.31](https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/fuse.h). The supervisor handles [lookups, create, rename, unlink, directories and symlinks](src/guest_fuse_walk.blood), [stat, statx, chmod, utimensat and filesystem statistics](src/guest_fuse_stat.blood) and [file I/O](src/guest_fuse_io.blood) including positional and vectored reads and writes, seek, truncate, append, flush and fsync. Use `fsync` to detect writeback errors. `close` releases the guest descriptor even if the daemon rejects `FLUSH`.

The [scheduler](src/guest_fuse_ops.blood) allows 16 independent reads or metadata queries in flight. Replies match by request ID. Sequential reads through duplicates share an offset. Writes and namespace changes wait for earlier requests. The negotiated transfer limit is at most 128 KiB per request. The supervisor accepts 64 outstanding calls and tracks 256 open file descriptions. A full request queue returns `EAGAIN`. A daemon that stalls an active request for 30 seconds is disconnected. Unmount the disconnected tree before starting a replacement. Old file descriptors remain disconnected. The [stress test](tests/guest_fuse.py) exercises backpressure and intentionally waits for that timeout.

Use a dedicated private mountpoint and absolute UTF-8 paths. Symlinks can resolve within the same virtual tree, with a limit of 40 links. Cross-mount links return `EXDEV`. This experimental subset lacks virtual mount table entries, general `chdir` into the tree, hard links, ownership changes, file-backed `mmap`, execution, xattrs, locking, splice, device cloning and checkpointing of active connections. Other operations and unrecognized aliases can see the underlying directory. Keep sensitive files outside it. See the [security model](SECURITY.md#guest-fuse).

### Serving files through a Blood worker

By default, `--directfs=true` uses ordinary Linux mounts in the guest. To serve a dedicated root, system projection or bind mounts through a separate [Blood filesystem server](src/fuse.blood), use `--directfs=false`. This requires read/write access to `/dev/fuse` and permission to create private FUSE mounts. Failure to start the server aborts the launch.

`--gofer-network-namespace=new` starts a direct filesystem broker or FUSE worker in its own empty network namespace. The default direct configuration uses no broker. The guest keeps its configured network. By default the worker retains its startup network namespace. With `--gofer-network-namespace=null`, a [sandbox owner](src/sandbox.blood) pins the empty namespace of its worker. Authenticated members in the same user namespace can reuse it. An independent rootless sandbox creates its own empty namespace. `debug ID` reports `goferNetworkShared` when the worker joined an owner's namespace.

`--shared-root=/absolute/directory` selects the directory identity used for that check. The directory must be private and owned by the caller. The runtime creates it with mode `0700` if absent. Specifying a shared root implies `null` unless `new` is explicit. Otherwise null mode compares the runtime roots. The owner compares pinned directories by device and inode, so replacing a directory breaks reuse. Runtime state and control sockets stay under `--root`. Unlike [runsc’s namespace pin](https://github.com/google/gvisor/blob/master/runsc/container/null_netns.go), this pin lives only for the owner’s lifetime and leaves no bind mount behind. Worker mode `host` and paths to existing namespaces are unsupported.

`--host-uds=none` or `--host-fifo=none` selects the read-only worker for all host inputs. It hides both named pipes and Unix sockets in the source tree, including entries created after launch. Guest tmpfs mounts still support both kinds of files. Explicit `--directfs=true`, passthrough inode numbers and host socket or FIFO access modes conflict with these settings. `--fsgofer-host-uds=false` selects the same restrictions. Explicitly passed standard streams are unaffected.

`--allow-suid=false`, `--net-raw=false` and `--allow-packet-socket-write=false` select existing restrictions. The runtime requires no-new-privileges and denies raw IP and packet sockets. Each flag rejects `true`.

```sh
./runb --directfs=false do /bin/sh -ec 'cat /etc/hostname; ls /usr/bin | wc -l'
./runb --directfs=false --file-access=exclusive --file-access-mounts=shared \
    run --bundle /path/to/bundle demo
```

The two cache settings default to `shared`, which revalidates paths, keeps open files pinned across host replacement and invalidates file contents on reopen. The shared worker clears cached data on each open. A descriptor already open can still see older bytes or read an unlinked file. In particular, reading one byte at a time does not require a new [FUSE attribute query](https://libfuse.github.io/doxygen/fuse__common_8h.html) for every byte. File bind mounts pin the original inode, so replaceable files belong inside a mounted directory.

The proxy assigns [sequential inode numbers](src/fuse_nodes.blood) to at most 262,144 distinct identities per connection. Directory entries and `stat` share the same number for hard links on the same device with the same cache policy. Shared and exclusive sources have separate identities.

[`--inode-numbers=virtual`](https://github.com/google/gvisor/blob/master/runsc/config/config.go#L1367-L1383) selects FUSE automatically. `--inode-numbers=passthrough` uses the inode numbers of directly mounted files. The runtime rejects conflicting explicit settings and passthrough with EROFS inputs. Without a flag the backend determines the behavior. Direct mode also exposes underlying device numbers. Private upper layers can supply their own file identities.

`--dcache=N` controls name retention. For a dedicated read-only direct root outside Docker, an explicit nonnegative limit selects the filesystem worker and lets the supervisor remember up to 4,096 successful regular file names in insertion order. When a worker is requested through its network options, the cache defaults to 256 names. The `open_probe_skips_total` counter measures avoided metadata probes. Linux can return `EAGAIN` for a [cache-only lookup](https://man7.org/linux/man-pages/man2/openat2.2.html) even when the file exists. Such a miss goes to the filesystem worker. On exclusive FUSE inputs new names get a zero timeout while more than N non-root nodes are live. The default limit is 65,535 nodes. Linux owns the outstanding lookup references. Shared inputs always revalidate. Zero disables name reuse and `-1` restores the defaults. The option leaves inode numbering, EROFS images, file data and open handles unchanged.

| Option | Applies to |
| --- | --- |
| `--file-access` | A dedicated bundle rootfs or `do --root DIR` |
| `--file-access-mounts` | Explicit binds and system directories projected from host `/` |

**Use `exclusive` only for immutable sources.** It allows an hour of name and attribute caching, reuse of data pages and directory entries, and stale results if the input changes. When every source is exclusive and the kernel supports it, the worker skips repeated file-open messages and supplies attributes in batches during directory enumeration. On a cache miss the worker reopens the source and checks its identity. See [Linux FUSE I/O modes](https://docs.kernel.org/filesystems/fuse/fuse-io.html) and the [low-level operation reference](https://libfuse.github.io/doxygen/structfuse__lowlevel__ops.html).

The proxy exports directories, regular files and symlinks. It refuses recursive directory binds and direct writes to sources. A pinned regular file can use `rbind` because it has no child mounts. Writable files require a private copy in this mode. Use `--overlay2=root:memory` for a writable bundle root and `--overlay2=all:memory` for writable OCI binds. [`sandboxexec`](#sandboxoptions) gives host mounts a private writable layer by default. Changes live in the private upper layer. Sockets, devices and FIFOs in the source tree cannot be opened through this interface. The runtime still supplies its usual separate virtual mounts and standard devices. See [the security model](SECURITY.md#proxied-filesystems) for limits.

### EROFS images

Run a command in a trusted, immutable [EROFS image](https://docs.kernel.org/6.12/filesystems/erofs.html) with `./runb do --erofs /absolute/path/root.erofs /bin/sh`. Changes go to a private memory overlay. To require a read-only root, put `--overlay2=none` before `do`. A read-only image must contain the mountpoints used by the bundle. Precreate `/dev`, `/proc` and `/sys` for the default mounts.

The [rootfs annotations](https://github.com/google/gvisor/blob/master/runsc/boot/sentryapi/mount_hints.go) below select an image in place of the OCI root directory. Set `root.readonly` to false for a writable overlay. The last two annotations are optional. Without an overlay, the image is read-only.

```json
{
  "dev.gvisor.spec.rootfs.type": "erofs",
  "dev.gvisor.spec.rootfs.source": "/images/root.erofs",
  "dev.gvisor.spec.rootfs.overlay": "memory",
  "dev.gvisor.spec.rootfs.options": "size=64M"
}
```

An OCI mount such as `{"destination":"/data","type":"erofs","source":"/images/data.erofs","options":["ro"]}` attaches another image. Use `--overlay2=all:memory` and omit `ro` for a private writable mount. Root and secondary images require absolute regular file paths without symlink components. The runtime uses its [Blood FUSE worker](src/erofs_fuse.blood) for all inputs in this configuration, including ordinary host binds. It requires `/dev/fuse`. The image content is cached as immutable in every mode. File access settings still apply to ordinary host inputs.

The [reader](src/erofs.blood) handles compact and extended inodes, flat data, inline tails, block maps, indexed chunks, holes and device ranges appended to the same file. It checks superblock CRC32C when present. [Directory lookup](src/erofs_directory.blood) uses binary search inside and across blocks. When Linux requests names and attributes together, the worker reads nearby inode headers in batches of up to 4 KiB. The worker exports directories, symlinks and regular files including hard links. It skips ACLs and special nodes. Guest mount records identify FUSE or OverlayFS.

On a read-only image, [`statfs` and `fstatfs`](src/erofs_statfs.blood) report the [EROFS type, block size and block count](https://github.com/google/gvisor/blob/master/pkg/sentry/fsimpl/erofs/erofs.go#L246), a 255-byte name limit and no free space. Capacity includes all declared data devices. Linux supplies the mount flags. A writable overlay has separate filesystem statistics.

The [attribute reader](src/erofs_xattrs.blood) supports `getxattr` and `listxattr` on read-only image files and directories, including descriptor and no-follow variants. It reads [inline and shared values](https://github.com/torvalds/linux/blob/v6.12/fs/erofs/erofs_fs.h#L178-L241) and expands [long name prefixes](src/erofs_prefixes.blood). It exposes `user.*` except `user.overlay.*` and `user.bvisor.input`. The reader accepts up to 1,024 entries and 256 visible names per inode. On a writable overlay the guest uses the private attribute store and cannot read the image’s underlying attributes.

For compression, use `mkfs.erofs -zzstd root.erofs rootfs/`, `-zlz4` or `-zdeflate`. The [Zstandard](src/erofs_zstd.blood), [LZ4](src/erofs_lz4.blood) and [DEFLATE](src/erofs_deflate.blood) readers support [legacy and compact indexes](src/erofs_zmap.blood), raw extents, large physical clusters and compressed inline tails. They accept 512-byte to 4 KiB blocks with one logical cluster per block. Each compressed extent is limited to 1 MiB of encoded data and 12 MiB after decoding.

The [packed inode](https://github.com/torvalds/linux/blob/v6.12/fs/erofs/zmap.c#L550-L563) can hold whole files and file tails created with `-Efragments` or `-Eall-fragments`. The worker checks that every referenced range fits the packed file. It handles interlaced literal data and reuses a decoded extent for reads from adjacent files. Deduplicated images made with `-Ededupe` can share a prefix of a compressed extent. Each read returns only the bytes referenced by that file. Other codecs are unsupported.

For a split root image with indexed chunks, supply every data file in device order, for example `./runb do --erofs /images/meta.erofs --erofs-device /images/data.blob /bin/sh`. Each file must be an immutable regular file. Up to 128 separate files can be specified. If no data files are given, indexed references to extra devices need the corresponding block ranges appended to the image. Do not combine separate files and appended ranges.

The [containerd shim](src/shim_io.blood) accepts a single [read-only EROFS view](https://github.com/containerd/containerd/blob/main/plugins/snapshots/erofs/erofs.go) with `ro`, optional `loop` and repeated `device=/absolute/path` options. The worker reads the regular files directly without creating loop devices. The bundle’s root mountpoint must be `rootfs`. A shim bundle can include secondary EROFS mounts. Only the Create request can specify a root image. The task API test uses a real shim socket with a synthetic Create request because the tested daemon lacks an EROFS snapshotter. Multi-mount templates and dm-verity are unsupported.

With `mkfs.erofs` from erofs-utils 1.8.6 and a local runsc, run `python3 tests/erofs.py --runsc /path/to/runsc` to [compare seven layouts](tests/erofs.py) and test 35 additional compression configurations with bVisor. Add `--proxy shared` or `--proxy exclusive` to test those flags. Pass `--erofs` to [benchmark.py](tests/benchmark.py) or [latency.py](tests/latency.py) to create one shared root image before timing. Run `python3 tests/erofs_attrs.py` on a temporary filesystem with user attributes to test six more image layouts.

### Guest extended attributes

The [Blood attribute store](src/xattrs.blood) handles the path, no-follow and descriptor forms of set, get, list and remove for [Linux user attributes](https://man7.org/linux/man-pages/man7/xattr.7.html). Values created by the guest are private to one container. They follow renames and hard links, remain available through open descriptors after unlink and disappear on teardown. Host attributes stay hidden, even on direct writable binds. Guest attribute updates leave the backing file and its change time untouched.

```sh
./runb do python3 -c 'import os
with open("/tmp/item", "w") as f:
    os.setxattr(f.fileno(), "user.note", b"guest")
    print(os.getxattr("/tmp/item", "user.note").decode())'
```

Ordinary attribute lookups start from a pinned working directory or guest root. A relative path can include non-UTF8 bytes, a directory renamed during use or a literal ` (deleted)` suffix. A climb above the starting directory requires a verified path back to the guest root. In Docker the [file actor](src/docker_file_actor.blood) uses the requesting thread’s filesystem IDs and groups for every synchronous operation. An earlier open does not preserve permission to read a value after a credential change.

Only regular files and directories support `user.*` values. ACLs, capabilities, security labels and arbitrary namespaces are unsupported. Descriptor operations require [pidfd_getfd](https://man7.org/linux/man-pages/man2/pidfd_getfd.2.html) on an owned guest task. Individual names are limited to 255 bytes and values to 64 KiB. A container may retain up to 1,024 attributed inodes, with 256 names per inode and a 4 MiB total budget including a charge per entry. A populated inode retains a metadata descriptor, including after unlink. Removing its last attribute releases the pin. [Filesystem checkpoints](src/saved_attributes.blood) can save guest attributes on selected private mounts. Include all mounts with attributed files, even for a process checkpoint. Values and binary names go in a private `user-xattrs.bin` alongside the archives. The runtime checks the layer, inode type, file metadata and attribute budgets before rebuilding the guest store. An unlinked file, an unrepresentable pathname or an omitted mount can prevent export. Restore a combined image with its matching `--fs-restore-image-path`.

### SandboxOptions

`./runb sandboxexec --options FILE COMMAND [ARGS...]` reads a [SandboxOptions message](https://pkg.go.dev/gvisor.dev/gvisor/sandboxexec/proto/sandbox_options_go_proto#SandboxOptions). [The parser](src/sandbox_proto.blood) accepts binary protobuf and a subset of [text format](https://protobuf.dev/reference/protobuf/textformat-spec/) with quoted strings, nested messages, repeated fields and comments. Inputs are limited to 1 MiB. Unknown fields, duplicate singular fields and unsupported policy requests fail.

The default root is an empty tmpfs with proc, dev, sys and tmp mounts. Supply all required executables, loaders and libraries. For example, for a trusted bundle containing a statically linked `/app/tool`, use an options file like this with the absolute source directory adjusted.

```text
mounts { target: "/app" host_mount { host_path: "/absolute/path/to/app" } }
mounts { target: "/work" sandbox_tmpfs_mount {} }
env_vars { name: "OUTPUT" value: "/work/result" }
stdout_file: "/tmp/new-guest-output"
stderr_file: "/tmp/new-guest-errors"
start_timeout_ms: 5000
```

**Host writes now default to private copies.** This follows the [SandboxOptions mount definition](https://github.com/google/gvisor/blob/master/sandboxexec/proto/sandbox_options.proto#L67-L75) and differs from earlier bVisor versions and [runsc's command implementation](https://github.com/google/gvisor/blob/master/runsc/cmd/sandboxexec.go). Directories get a private overlay. A single regular file is copied to tmpfs. Even `--overlay2=none` leaves this default in place. Use `--overlay2=all:memory,size=64M` to set a size limit on each private layer. To write directly to the underlying host path, explicitly request `passthrough` on that mount. This requires direct mode and conflicts with `--overlay2=all:memory`. Ordinary OCI bind mounts and `do --volume ...:rw` keep their existing behavior.

```text
mounts { target: "/results" host_mount {
  host_path: "/absolute/path/to/results"
  options { passthrough: true }
} }
```

The initial environment contains `HOME=/`. Use an explicit value, `policy: ENV_VAR_POLICY_FORWARD` or `policy: ENV_VAR_POLICY_UNSET` for each variable. The following fields publish two services to local host clients and record supervised syscalls separately from guest output.

```text
networking_options {
  enable_external_networking: false
  port_mappings { sandbox_port: 8000 host_port: 18000 port_mapping_type: PORT_MAPPING_TYPE_TCP }
  port_mappings { sandbox_port: 5353 host_port: 15353 port_mapping_type: PORT_MAPPING_TYPE_UDP }
}
debug_options { enable_debug_logs: "true" debug_log_file: "/tmp/new-supervisor-log" }
```

* [Port mappings](src/mapped_ports.blood) connect host IPv4 loopback to private guest IPv4 loopback. Both ports must be in 1–65535. TCP is the default. Up to 32 distinct host port and protocol pairs can be published. The relay supports 64 active TCP clients and 128 UDP senders in total. UDP associations expire after 30 idle seconds. On a userspace network, each [UDP sender](src/mapped_udp.blood) has its own private source port. The supervisor checks all descriptor numbers for mapped workloads, so applications can use low socket numbers. Packets can be dropped under load. The relay allows up to one second to drain replies after exit.
* External networking selects the [sandbox network](#networking) independently of inbound mappings. Mappings are unavailable with host networking or a shared sandbox. Domain allowlists and denylists are rejected.
* Debug logging uses the supervisor's syscall trace and its selection filter. It covers only supervised calls. `enable_debug_logs` accepts the strings `"true"`, `"1"`, `"false"` or `"0"`. Supplying a file alone enables logging. A file with an explicit disable is an error. If enabled without a file, the trace goes to the caller's stderr.

The CLI prints a supervisor PID and a local control socket path. It waits for the job and reports launcher success even if the command exits nonzero. Guest output defaults to `/dev/null`. Use fresh absolute paths for debug logs. Output and debug paths create files with mode 0600 and refuse existing files except `/dev/null`. [The integration suite](tests/integration.py) exercises the same job with both encodings.

## OCI lifecycle

`spec` creates a new `config.json` and refuses to overwrite one. It defaults to a read-only `rootfs` under the bundle directory. Supply a Linux x86-64 filesystem with your program, its loader and libraries, and mountpoints for `/proc`, `/dev` and `/sys`. The following self-contained example selects the read-only host system projection instead.

```sh
bundle=$(mktemp -d)
state=$(mktemp -d)
runtime() { ./runb --root "$state" "$@"; }

runtime spec --bundle "$bundle" -- /bin/sleep 120
python3 - "$bundle/config.json" <<'PY'
import json, pathlib, sys
path = pathlib.Path(sys.argv[1])
config = json.loads(path.read_text())
config["root"]["path"] = "/"
path.write_text(json.dumps(config))
PY

runtime create --bundle "$bundle" demo
runtime state demo
runtime start demo
runtime exec --env FOO=bar demo /bin/sh -c 'echo "$FOO"; uname -a'
runtime read demo /proc/version
runtime debug --ps demo
runtime pause demo
runtime resume demo
runtime events --stats demo
runtime kill demo TERM
runtime wait demo
runtime delete demo
```

The global `--root` is a private, caller-owned state directory, normally `$XDG_RUNTIME_DIR/bvisor-UID` or `/tmp/bvisor-UID`. Use the same directory and OS user across commands. IDs can be shortened to an unambiguous prefix.

* `run --bundle DIR ID` waits, returns the guest exit status and removes state. `run -d` and `create` persist state until `delete`. Redirect the guest's standard descriptors on detached launches when the caller needs EOF.
* `list --sandbox` shows standalone containers and sandbox owners. Add `--quiet` for IDs or `--format=json` for OCI states. The text table’s owner is the creator’s `USER` when it is a valid ID, with a numeric UID fallback. The OS account owning the state directory controls access.
* `create` prepares a gated process. `start` releases it. `ps` reports the host PID of that process alongside the owning sandbox ID. `debug --ps` shows the guest process table. Add `--format=json` to that command for structured guest PIDs, parents, thread counts, CPU time and memory estimates. The initial program is PID 1 and inherits the usual responsibility for reaping orphans. When present, the filesystem worker is outside the guest PID namespace.
* `exec` accepts argv or `--process FILE`. `--pid-file` writes a host PID and `exec --internal-pid-file` writes a guest PID. `kill --pid`, `kill --pgid` and `wait --pid` use guest IDs. Only supervised programs have recorded exit statuses. Exec statuses are retained in memory while the initial program lives.
* [Foreground clients](src/console.blood) queue terminal signals before launching the workload. A signal received during startup or a poststart hook is forwarded after the launcher receives the guest PID and finishes the hook. The supervisor and hooks keep the caller’s original signal mask.
* `--control-rpc-stop-timeout=15s` sets the [shutdown grace period](src/control_stop.blood) for connected control clients. It accepts nonnegative durations such as `250ms` or `1.5s`. A value of `0` processes ready requests without waiting. After recording the stopped state, the supervisor takes one pass through the connection backlog, closes the listener and answers late `wait` and `delete` requests. The ordinary 128-connection limit and each client’s two-second request deadline still apply.
* [Linux treats PID 1 specially](https://man7.org/linux/man-pages/man7/pid_namespaces.7.html). For controller requests such as `kill demo TERM`, [the signal dispatcher](src/proc.blood) checks the initial thread’s ignored, caught and blocked signal masks. For standard terminating signals with a default disposition it uses SIGKILL and reports the requested signal’s exit status. This check can race with changes to signal handlers and does not emulate core dumps. The default `--signal-unkillable-policy=linux` keeps the kernel’s PID 1 rules for signals from guest processes.
* `--signal-unkillable-policy=none` extends this disposition check to [guest signals](src/peer_signals.blood) targeting the main thread of the container init via `kill(1, sig)`, `tkill(1, sig)` or `tgkill(1, 1, sig)`. SIGKILL and SIGSTOP use the init pidfd. Caught and ignored signals stay with Linux. Blocked signals remain available to `sigwait` and `signalfd`. When PID 1 releases its mask with `rt_sigprocmask`, a pending standard fatal signal can trigger default termination. The check can race with changes to the signal mask or disposition. Other ways of changing the mask, including `sigreturn`, retain Linux behavior. The option leaves group targets, nested PID namespaces, queued signals, pidfd calls, real-time signals and terminal job control signals under Linux rules. After any task on a notification listener attempts to apply a guest Landlock policy, that listener’s tasks use Linux signal delivery. `debug ID` reports `signalUnkillablePolicy`. Run `python3 tests/peer_signals.py --rounds 100` to exercise signal delivery just after `fork` on both platforms.
* `--console-socket PATH` transfers the PTY master to a listening Unix socket. With `process.terminal`, the runtime binds the container’s PTY slave at `/dev/console` on a private `/dev` tmpfs. A terminal exec receives its own standard streams and leaves the container console unchanged. `--pass-fd HOST:GUEST` accepts regular files and pipes and may be repeated. `run` and `exec` accept a regular file via `--exec-fd HOST`. The [descriptor checks](src/confinement.blood) exclude directories, path handles, sockets and several kernel filesystems. Each donated descriptor grants access to the underlying host object.
* [Terminal controls](src/pty_control.blood) support `openpty`, raw mode, input flushing, packet mode, locking and window changes on the guest’s private devpts instance. Termios and window changes also work on the job’s allocated console and duplicates of its original slave descriptor. Reopening `/dev/console` gives a separate description with query access only. The supervisor retains the original slave until the job exits, which can delay EOF on the master.
* [CLI logging](#cli-logging) supports error and debug files, JSON and command filters. `--strace` records selected supervised system calls.
* Add `--user-log FILE` after `create`, `run` or `restore` to append JSON lines for missing syscalls. Each line has `time`, `level` and `log` fields. The first 256 distinct numbers reaching the base filter's ENOSYS fallback are reported once per supervisor, including exec jobs. Policy denials, disabled features and unsupported arguments to recognized calls are excluded. Expect extra notifications for unsupported calls when this option is active. Keep the file outside guest mounts. With `--strace --debug-to-user-log`, the user log also receives one debug record per selected supervised call. It contains the syscall number and name. Paths, arguments and thread IDs are omitted.

### Bundle flag overrides

Use `--allow-flag-override` to let a trusted OCI bundle provide [selected launch options](src/flag_annotations.blood). For example, `"dev.gvisor.flag.strace-syscalls": "openat,close"` selects two calls for a trace. Add `"dev.gvisor.flag.strace": "true"` to enable tracing. All annotation values are strings. Switches take `true` or `false`.

* Trace options include `debug` and `strace` (which must agree), `strace-syscalls`, `strace-event`, `debug-to-user-log` and `strace-log-size`. The bundle can lower the CLI payload limit.
* Other supported suffixes are `proc-listings`, `netlink-route`, `netlink-diag`, `netlink-uevent`, `tcp-delayed-ack` and `control-rpc-stop-timeout`. Configured proc stubs require listings.
* `state-engine` selects the default checkpoint format when the CLI leaves it unset. `net-disconnect-ok=false` and `allow-connected-on-save=false` can tighten the operator’s network checkpoint settings. `in-sandbox-cgroup=v2` selects unified mount handling.
* `oci-seccomp` can only be set to `true`. Enabling `app-huge-pages` requires the operator to enable it first.

Unknown `dev.gvisor.flag.*` keys fail launch when overrides are enabled. With overrides off, only the existing traffic and pause restrictions apply. Their limits hold in either mode.

### Shared sandboxes and hooks

Using the bundle and shell function above, create a sandbox owner and a member. The owner keeps the sandbox alive without executing the configured `sleep` program.

```sh
runtime create --no-root-container --bundle "$bundle" pod
runtime start pod
runtime run --sandbox-id pod --bundle "$bundle" -d member
runtime exec --new-pidns member /bin/sh -c 'echo "Nested PID is $$"'
runtime delete --force pod
runtime wait member
runtime delete member
```

[`src/sandbox.blood`](src/sandbox.blood) also recognizes the CRI annotations `io.kubernetes.cri.container-type` (`sandbox` or `container`) and `io.kubernetes.cri.sandbox-id`. A sandbox owner with a configured process runs it unless `--no-root-container` is set. Members share the user, network, IPC and UTS namespaces, boot ID and hostname. Each member has its own filesystem, PID namespace, resource accounting and supervisor. A pidfd ties members to the original owner even if its name is reused. Joining a host-network owner requires explicit `--network=host`. An exec job with `--new-pidns` gets a private proc mount and runs as PID 1 in a child namespace. Its outer guest PID remains the target for `wait` and `kill`.

The [product name annotation](https://github.com/google/gvisor/blob/master/runsc/specutils/specutils.go) `dev.gvisor.dmi.product-name` sets a value of up to 255 bytes in the synthetic `/sys/class/dmi/id/product_name` and `/sys/devices/virtual/dmi/id/product_name`. The owner supplies this value for the entire sandbox. Both paths are absent by default.

### OCI mount options

A [bind mount](https://github.com/opencontainers/runtime-spec/blob/v1.2.1/config.md#configLinuxMountOptions) may use `"type":"bind"`. With a `bind` or `rbind` option it can also omit `type` or use `""` or `"none"`. The same proxy, overlay and source restrictions apply. Nonempty per-mount UID or GID maps are rejected. [Mount options](src/mount_options.blood) include timestamp controls and their recursive variants. A read-only, no-exec or no-symlink restriction takes precedence over a conflicting permission. Binds always retain inherited access restrictions.

Use [`tmpcopyup`](src/tmpcopyup.blood) to start a tmpfs with the contents of its mountpoint. For example, with `/opt/app/cache` in the bundle’s rootfs, add this entry to `mounts`.

```json
{
  "destination": "/opt/app/cache",
  "type": "tmpfs",
  "source": "tmpfs",
  "options": ["tmpcopyup", "size=32m", "mode=0750", "noexec"]
}
```

The runtime pins the covered directory and copies into a new tmpfs before starting the guest. It preserves file and directory modes up to `01777`, access and modification times, hard links within the tree and symlink text. The root mode comes from the tmpfs options. Copies belong to the mapped user and group. Host xattrs and ACLs are omitted. The source must remain stable. Direct access also supports FIFOs. The file proxy exposes only its usual directory, regular file and symlink view.

Copying fails on a visible nested mount, device, socket, non-UTF-8 name or link, or exhausted tmpfs capacity. The [snapshot index limits](src/archive_links.blood) apply, with paths shorter than 4,096 bytes and directory depth below 128. Generated device and system trees cannot use this option. A [filesystem restore](#filesystem-snapshots) replaces the entire selected tmpfs and skips copy-up, including for paths deleted before the checkpoint. The `ro` option takes effect after copying.

The runtime applies [mount propagation](https://man7.org/linux/man-pages/man2/mount_setattr.2.html) to the guest’s detached mount tree in bundle order. Use `shared`, `private` or `unbindable` for one mount and prefix the option with `r` to include its visible descendants. A nested mount with its own propagation option can override a preceding recursive choice. New shared peer groups are local to each launch or exec. Host-to-guest slave propagation is unavailable.

### OCI device nodes

[Device declarations](src/devices.blood) in `linux.devices` can create private FIFOs (`type: "p"`) and name the six built-in character devices (`"c"` or `"u"`) at additional paths under the private `/dev` tmpfs. For example, `{"type":"p","path":"/dev/events","fileMode":384}` gives the mapped user a mode 0600 FIFO. The default FIFO mode is 0666. The FIFO is recreated empty at launch. Character devices use the pinned source’s permissions and mapped ownership. A conflicting mode, owner or device number fails setup.

With `--character-device-policy=emulated-only`, [device binds](src/device_binds.blood) can also name any of `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random`, `/dev/urandom` or `/dev/tty` as the exact source. For example, `--character-device-policy=emulated-only do --volume /dev/zero:/dev/custom:ro ...` adds a read-only alias. In OCI bundles the bind must follow the private `/dev` tmpfs. The runtime resolves the name to a fixed, verified Linux device. These devices use Linux drivers. The flag selects the read-only FUSE worker for host inputs and conflicts with `--directfs=true` and inode passthrough. Device binds require `R168` or newer for process checkpoints. `statefile --get=device_binds` counts them. Restore checks their permissions even with argument validation disabled.

[OCI device access rules](https://github.com/opencontainers/runtime-spec/blob/v1.2.1/config-linux.md#allowed-device-list) apply to every alias by device number. Read and write grants can differ with `--device-cgroup=enforce`. For example, deny all devices, then allow character device 1:5 with `access` set to `r` for read-only `/dev/zero`. A combined open requires both grants. The master and slave classes of private PTYs must match in each direction. Other cgroup modes require matching read and write permissions. Up to 128 declarations are allowed. Paths must be canonical, distinct from nested mounts and masks, and outside the standard links and reserved directories. The runtime refuses arbitrary character and block devices, including host GPU, FUSE and TUN nodes.

**`--allow-hooks` permits execution of bundle commands on the host.** Only use it with trusted bundles. [Hook handling](src/hooks.blood) supports prestart, createRuntime, createContainer, startContainer, poststart and poststop. A hook receives state JSON on stdin. A setup hook failure aborts launch. Post-hook failures are reported and timeouts terminate the hook’s process group. Hook commands recorded in the private state directory can run when another client starts or deletes a container.

### Docker configuration

The [Docker quickstart](README.md#use-with-docker) shows how to make `runb` the default for either the system daemon or a [rootless Docker daemon](https://docs.docker.com/engine/security/rootless/). Docker sends tasks to the native containerd shim using `runtimeType: io.containerd.runb.v1`. Put the root-owned `runb` binary and its `containerd-shim-runb-v1` symlink on the containerd service's PATH.

Use the systemd driver for [rootless Docker resource limits](https://docs.docker.com/engine/security/rootless/tips/#limiting-resources). Docker 26 can omit launch-time resource settings with the rootless cgroupfs driver. In that case the shim applies bVisor’s default limits. When Docker uses its systemd cgroup driver, the shim requests a [delegated scope](https://systemd.io/CGROUP_DELEGATION/) for each container under `system.slice` for rootful Docker or the user manager’s `app.slice` for rootless Docker. The `guest` leaf supports launch limits, `docker stats` and `docker update` even for containers started without limits. The cgroupfs driver uses an existing delegation or requests a fresh systemd scope when needed. On hosts without systemd, delegate `cpu`, `memory` and `pids` explicitly. Set `BVISOR_SHIM_CGROUP_ROOT` in containerd’s environment to select an explicit writable parent instead.

The [Docker helpers](src/docker.blood) edit the [daemon runtime configuration](https://docs.docker.com/reference/cli/dockerd/#configure-runtimes-using-daemonjson). To preview the change with a temporary file, run the following commands.

```sh
config=$(mktemp -d)/daemon.json
./runb install --config_file "$config" --shim
cat "$config"
./runb uninstall --config_file "$config" runb
```

The default path is `/etc/docker/daemon.json`. For rootless Docker, pass `--config_file "${XDG_CONFIG_HOME:-$HOME/.config}/docker/daemon.json"` to both commands as the daemon user. The parent directory must exist. An existing, different runtime entry requires `--clobber`. The command preserves unrelated values and writes atomically. Reload the selected daemon after changing the live file.

With `install --shim`, select the runtime explicitly with `docker run --rm -it --runtime=runb alpine /bin/sh`. Adding `--default` sets `default-runtime` to the registered name. You can still use `--runtime=runc` for workloads that require it. Change or remove `default-runtime` before uninstalling its runtime. Without `--shim`, the helper writes a legacy path and runtime arguments for clients that invoke the OCI binary directly.

Docker resolves users and supplementary groups from the image. The [Docker credential setup](src/credentials.blood) maps IDs 0 through 65535 relative to the engine's user namespace. [RootlessKit](https://docs.docker.com/engine/security/rootless/) supplies the login user and subordinate ranges. The shim rejects IDs outside this range and explicit remapping. Both init and `docker exec -u` select real Linux credentials. Ordinary file opens use the calling task's identity under Landlock, including after switching users.

Blood [checks Docker group and capability changes](src/docker_changes.blood) on all three backends. Traced `setgroups` and `capset` compare freshly read operands with the issuing thread’s verified pre-change credentials. A group comparison includes every duplicate. An explicit capability target must be that thread’s own ID in its PID namespace. Blood rejects invalid requests and answers unchanged credentials directly. Linux applies actual changes on the requesting thread. On the notify backend, Linux reads the arguments again and verifies its own permission checks. The [Docker test](tests/docker_engine.py) accepts `--notify-credentials` to exercise that path, including 65,536 groups.

For [standalone tasks](src/fixed_credentials.blood), systrap and ptrace use a syscall stop for `getgroups`, `getresuid`, `getresgid`, `capget` and `capset`. Blood answers the three primary IDs from the full 32-bit OCI identity and reads supplementary groups from the calling thread. A tracked child can reuse the immutable list. A new launch starts with its own list. The [credential fixture](tests/fixed_credentials.py) checks IDs above 65535, overlapping result pointers and thread and fork inheritance.

On systrap and ptrace, [Blood handles Docker credential output](src/docker_credential_queries.blood) while the calling thread is stopped. `getgroups`, `getresuid`, `getresgid` and `capget` use permission-checked copies into that thread. A peer `capget` resolves the target in the caller’s PID namespace and checks a thread pidfd around a fresh read. The [Docker fixture](tests/docker_credentials.c) checks these calls from a nonroot worker thread.

For UID 0, the runtime keeps a [subset of Docker's default capabilities](SECURITY.md#docker-credentials) in the container's own user namespace. For example, Debian APT can change directory ownership and drop to `_apt` for downloads. `--cap-drop=ALL` removes these privileges. The shim still sets no-new-privileges, applies the OCI seccomp filter and loads [Docker's default AppArmor profile](https://docs.docker.com/engine/security/apparmor/) when requested. Custom profiles and explicit `unconfined` requests are rejected. Raw sockets remain blocked, so Alpine’s BusyBox `ping` fails even when HTTP and HTTPS work.

For interactive Docker tasks the supervisor allocates the [PTY](src/console.blood) on the guest's private devpts mount. The shim receives the master and relays input, output and resize requests. Each interactive exec gets a separate PTY. The shell sees its own slave under `/dev/pts`, and `/dev/console` stays bound to the init terminal.

The standard shim includes [guest FUSE](#guest-fuse). To disable it for selected containers, register a second runtime with the same shim.

```sh
sudo /usr/local/bin/runb install --shim --runtime=runb-no-fuse --fuse=false
sudo systemctl reload docker
docker run --rm --runtime=runb-no-fuse --network=none busybox:1.37 sh -ec 'test ! -e /dev/fuse'
```

The equivalent entries in `daemon.json` use [Docker shim options](https://docs.docker.com/reference/cli/dockerd/#configure-runtimes-using-daemonjson). The [shim](src/docker_shim.blood) accepts the empty profiles `io.containerd.runb.v1.NoFuse`, `io.containerd.runb.v1.FuseCompat` and `io.containerd.runb.v1.Fuse`. These correspond to `--fuse=false`, `--fuse=compat` and `--fuse=true` in path-based `runtimeArgs`.

```json
{
  "runtimes": {
    "runb": {"runtimeType": "io.containerd.runb.v1"},
    "runb-no-fuse": {
      "runtimeType": "io.containerd.runb.v1",
      "options": {"TypeUrl": "io.containerd.runb.v1.NoFuse"}
    }
  }
}
```

The device check works with Docker's default profile. To **mount** a filesystem, the container's [seccomp profile](https://docs.docker.com/engine/security/seccomp/) must also allow `mount` and `umount2`. Apply a workload-specific profile with `--security-opt seccomp=/path/to/profile.json` and keep the rest of the restrictions. The supervisor handles both calls in Blood. The [offline Docker test](tests/docker_engine.py) reads a file from a minimal guest daemon with `--cap-drop=ALL`. No `--privileged`, `--cap-add=SYS_ADMIN` or `--device=/dev/fuse` is needed. The runtime option grants no networking or storage credentials.

Use trusted images. The [Docker entry point](src/docker_shim.blood) checks the `moby` namespace, full task ID, cgroup path and [daemon hook](SECURITY.md). It accepts Docker's systemd and cgroupfs defaults. The rootless path supports the standard `user.slice` and `/run/user/<uid>/docker` without changing the daemon's cgroup parent, exec root or executable. A custom cgroup parent, additional OCI hooks, nonstandard daemon paths and alternate networking setups can fail. Docker needs policy routing for IPv4 and for IPv6 when available. The [default routing rules](SECURITY.md#network-destinations) allow public egress and DNS through supported resolvers. Private services, other bridge members and replies to private clients can be unreachable. Docker Desktop remains unverified. Use `--network=none` for explicitly isolated workloads.

The [Docker CLI test](tests/docker_cli.py) ran against separate rootful and rootless Docker Engine 26.1.5 daemons on Debian 13 with containerd 1.7.24, overlay2 and systemd cgroup v2. It compares group membership, non-root users and resource limits with runc. It exercises interactive Alpine init and exec, resizing, Ctrl-Z, foreground resume, Ctrl-C, group-based file access, a writable tmpfs on a read-only root, capability drops, AppArmor, PID enforcement and live resource updates. The optional Debian check installs curl in a disposable container and fetches the headers of Debian’s HTTPS mirror.

Use a trusted local `alpine:latest` image, `runb` as the default and `runc` for comparison. The Debian check also needs a local `debian:trixie` image and network access. Select the matching Docker context or socket for each invocation.

```sh
python3 -B tests/docker_cli.py rootful --debian
python3 -B tests/docker_cli.py rootless --debian
```

The [Docker Engine test](tests/docker_engine.py) boots a diskless VM with no network adapter. It uses Docker Engine 26.1.5, containerd 1.7.24, cgroupfs, the vfs storage driver and Docker's default seccomp profile. It registers runb as the default, imports a local BusyBox image and checks group membership for init and exec, the guest kernel release, PID 1, a nonzero exit status and container removal. It verifies that the default runtime exposes the virtual FUSE device and a second runtime registered with `--fuse=false` hides it. A BusyBox probe with a narrow seccomp allowlist and all capabilities dropped reads a file through the guest daemon and checks the FUSE request sequence. To reproduce it, put trusted Linux amd64 binaries for `docker`, `dockerd`, `containerd`, `containerd-shim-runc-v2` and `runc` on PATH. Install QEMU, GNU cpio, `script` and static BusyBox, then run `python3 -B tests/docker_engine.py --kernel /path/to/vmlinuz --busybox /path/to/busybox`. The checks also cover the core file limit, no-new-privileges, renaming files and denial of a direct TCP connection to a metadata address. The test also checks a real interactive shell, a bounded memory failure and data retention across a container restart. Supply matching Debian kernel modules, including `fs/overlayfs/overlay.ko.xz`. With `--bridge-modules /lib/modules/<release>/kernel` and `dnsmasq` on PATH it checks DNS, HTTP and denied private destinations on an internal bridge. Add `--rootless --user-systemd` to exercise real user scopes in the offline VM. The test never contacts the host daemon.

For a rootless run, add `--rootless` to the test command. Include `rootlesskit`, `rootlesskit-docker-proxy`, `docker-proxy`, `newuidmap` and `newgidmap` on PATH. Inside the VM a UID 1000 user starts the daemon and CLI with a dedicated cgroup v2 subtree. The test bounds the parent at 1 GiB and 1,024 tasks, then verifies a container started without limit flags sees 768 MiB and 768 tasks. The VM supplies this delegation through `BVISOR_SHIM_CGROUP_ROOT` because it has no systemd manager.

### containerd shim

The [Blood shim](src/shim.blood) serves one OCI bundle per process using the [containerd runtime v2 lifecycle](https://github.com/containerd/containerd/blob/v2.1.5/core/runtime/v2/README.md). To use it with a disposable daemon, put a symlink named `containerd-shim-bvisor-v1` pointing to the absolute path of `runb` on **the daemon's PATH**. Select `--runtime io.containerd.bvisor.v1` in `ctr run`. The daemon, shim and client must be trusted. Use a dedicated regular user and keep the bundle and runtime state outside the guest.

[The live test](tests/containerd.py) does this automatically. It starts its own containerd, private network and PID namespace, and a temporary mount over `/run` in a private mount namespace. It needs unprivileged user namespaces and the util-linux tools `unshare`, `setpriv` and `mount`. Supply matching `containerd` and `ctr` executables. The following tests passed with containerd 2.1.5.

```sh
python3 tests/containerd.py --bin-dir /path/to/containerd/bin
python3 tests/containerd.py --bin-dir /path/to/containerd/bin --proxy shared
python3 tests/containerd.py --bin-dir /path/to/containerd/bin --proxy exclusive
python3 tests/containerd.py --bin-dir /path/to/containerd/bin --image --cgroup-root /sys/fs/cgroup/DELEGATED
python3 tests/containerd.py --bin-dir /path/to/containerd/bin --image overlayfs
python3 tests/containerd.py --bin-dir /path/to/containerd/bin --image --proxy exclusive --private-writes
python3 tests/containerd.py --bin-dir /path/to/containerd/bin --sandboxes
python3 tests/containerd.py --bin-dir /path/to/containerd/bin --relay
```

The test launches a `ctr`-generated rootfs job and a foreground job with distinct stdout and stderr, reconnects to a detached task after restarting the daemon, checks the PID and metrics, pauses and resumes the guest, runs piped and terminal exec jobs and sends SIGTERM. It checks the task events and final cleanup. [Protocol tests](tests/shim_cases.py) run with the normal integration suite. They also exercise partial frames, concurrent waits, FIFO backpressure, live terminal resizing, bind and read-only overlay snapshots, rejection of symlinked layers, cgroup updates, checkpoint/restore and cleanup after a shim crash.

* Use `ctr run --runtime io.containerd.bvisor.v1 --config /absolute/path/to/config.json --rm ID` with a supported OCI config. A standalone config can use an absolute dedicated rootfs. A `root.path` of `/` selects the [host system directory projection](#build-and-try-it). The test uses that projection. For a `rootfs` mountpoint, the shim accepts a directory bind or a [rootless OverlayFS snapshot](src/shim_overlay.blood).
* To generate the bundle with containerd 2.1.5, use `ctr run --runtime io.containerd.bvisor.v1 --rm --rootfs --read-only --cpu-shares 0 /absolute/path/to/rootfs ID /bin/uname -r`. Include the program, libraries and mountpoints for `/proc`, `/dev`, `/sys` and `/run`. The CPU flag avoids requesting a CPU weight when no controller is delegated. Without `--read-only`, direct mode writes to the supplied rootfs by default. The shim recognizes [containerd's default](https://github.com/containerd/containerd/blob/v2.1.5/pkg/oci/spec.go#L209) `/<namespace>/<id>` as a task identifier and uses bVisor's own cgroup placement. For the default devpts options, new slaves get mode 0600 when group 5 is unavailable.
* Add `--image` to the test to package a local [OCI image](https://github.com/opencontainers/image-spec/blob/v1.1.1/image-layout.md), import it and run its default command through [containerd's native snapshotter](https://github.com/containerd/containerd/blob/v2.1.5/plugins/snapshots/native/native.go). Use `--image overlayfs` for [containerd's OverlayFS snapshotter](https://github.com/containerd/containerd/blob/v2.1.5/plugins/snapshots/overlay/overlay.go#L552-L617) with `userxattr`. Both tests check layer precedence without contacting a registry. In direct mode, they modify a file, restart the task on the same snapshot, then verify that a new snapshot still has the original contents. The import daemon and client need mount permission in the disposable user and mount namespaces. The test restarts the daemon without those capabilities before launching the task. Add `--cgroup-root` independently to check CPU weight and memory limit in a delegated cgroup.
* To share a sandbox across tasks, set `BVISOR_SHIM_SANDBOXES=true` on the daemon. Launch both tasks in the same containerd namespace. Give the first task the [CRI annotation](https://github.com/containerd/containerd/blob/v2.1.5/internal/cri/annotations/annotations.go#L32-L35) `io.kubernetes.cri.container-type=sandbox`. Start it before creating a task with type `container` and `io.kubernetes.cri.sandbox-id` set to the first task’s exact ID. The [shim](src/shim_sandbox.blood) looks up a sibling bundle under the [containerd state directory](https://github.com/containerd/containerd/blob/v2.1.5/core/runtime/v2/bundle.go#L50-L70). Tasks share user, IPC, UTS and network namespaces. They have separate shims, mounts, PIDs and control sockets. Owner exit terminates members. Add `--sandboxes` to the daemon test for this case.
* Set `BVISOR_SHIM_SHARED_ROOT` to the same absolute private directory on the pod owner and member shims to reuse an [empty filesystem worker network](#serving-files-through-a-blood-worker). The shims keep separate state roots. This option leaves the pod’s guest network unchanged.
* Set `BVISOR_SHIM_NETWORK=sandbox` on the daemon to enable the [sandbox relay](#networking). It enables outbound traffic for **all tasks** launched with that setting. The default is `none`. Members must use the same network mode as the owner. The shim offers no host network or host loopback mapping. Set `BVISOR_SHIM_NETLINK` independently to `route`, `diag`, `uevent` or `all` for private netlink sockets. It defaults to `none`. The `--relay` test includes sandbox membership, local gateway echo and private netlink sockets inside the disposable network namespace.
* Docker and containerd default to [systrap](#systrap-compatibility), including [clone3 translation](#process-creation) and lifecycle tracking. Select another backend with `BVISOR_SHIM_PLATFORM` in the daemon environment. The shim reports this choice through `-info` and ignores workload environment variables.
* The default network is isolated loopback. Set `BVISOR_SHIM_PROXY=shared` or `exclusive` in the daemon's environment for read-only FUSE inputs. Set `BVISOR_SHIM_CGROUP_ROOT` to a delegated cgroup v2 parent for resource controls. The same environment and runtime directory must be available after a daemon restart. For a [delegated user scope](#user-systemd-scopes) on each shim task, set `BVISOR_SHIM_SYSTEMD_CGROUP=true` and leave the root unset. This uses an automatic scope name. The CRI cgroup parent convention below still needs a delegated directory.
* Set `BVISOR_SHIM_OVERLAY=root:memory,size=64M` for a private writable root per task. Use `all:memory,size=64M` to include private writable binds. The [overlay settings](#filesystem-snapshots) apply in direct and FUSE modes. Read-only roots stay read-only. Changes survive a daemon restart while the task is running and disappear when the task is replaced. The default leaves direct writes persistent and rejects writable proxied inputs. Pass `--private-writes` to the `ctr` test for the root-only case.
* [Task RPC coverage](COMPATIBILITY.md#containerd) is partial. The `ctr` tests disable CRI. The separate test below runs the CRI plugin. Kubernetes and arbitrary daemon-generated configurations remain unverified. See [Docker configuration](#docker-configuration) for Docker's separate shim entry point.

### Linux execution domains

Set [`linux.personality`](https://github.com/opencontainers/runtime-spec/blob/v1.2.1/config-linux.md#configLinuxPersonality) to `{"domain":"LINUX32"}` for `uname -m` to report `i686`. The native `LINUX` domain reports `x86_64`. Both require amd64 executables and use the same syscall ABI. The optional `flags` array must be empty. The [implementation](src/personality.blood) applies the requested value to each initial and exec task after dropping privileges. Linux tracks the value across clones. The Blood supervisor reads the calling thread’s [execution domain](https://github.com/gregkh/linux/blob/v6.12.113/fs/proc/base.c#L3034-L3043) for the synthetic `uname` result when the bundle selected `LINUX32`.

The [guest filter](src/filter.blood) accepts the query and `PER_LINUX` in both domains. Only a bundle launched with `LINUX32` can switch a thread back to [`PER_LINUX32`](https://github.com/gregkh/linux/blob/v6.12.113/include/uapi/linux/personality.h#L52). All other domain values and execution flags are blocked.

### CPU affinity

Set [`process.cpuAffinity`](https://github.com/opencontainers/runtime-spec/blob/main/config.md#configLinuxProcess) in a bundle to choose which CPUs run each stage. Use CPU IDs such as `"0,2-4"`, or `"all"` to request every CPU permitted by Linux and the current cpuset. An omitted or empty stage keeps the inherited mask. Choose IDs available on the target host. Linux rejects a request when none of its CPUs are available.

| Field | Where the mask takes effect |
| --- | --- |
| `createRuntime` | Launch helper and supervisor during creation, including the runtime hooks |
| `createContainer` | Init after cgroup placement, before the container creation hooks |
| `startContainer` | Init on start, before the start hooks or workload |
| `execRuntime` | Additional exec launcher before it enters the container cgroup |
| `execContainer` | Additional exec after cgroup placement |

Plain `exec` inherits the bundle’s exec settings. With `exec --process`, specify them in the supplied process file. A `cpuAffinity` object takes precedence over the older `execCPUAffinity.initial` and `.final` fields, which affect only additional exec jobs. The long-running shim keeps its original affinity. A mask sets the initial placement of a job. Use a [delegated cpuset](#resources-and-inspection) to restrict where it can run later.

### NUMA memory policy

Set [`linux.memoryPolicy`](https://github.com/opencontainers/runtime-spec/blob/main/config-linux.md#memory-policy) for the container's initial threads and separate exec jobs. The [Blood policy model](src/memory_policy.blood) exposes a single memory node. It records guest preferences without changing host page placement. For example, set `"memoryPolicy": {"mode":"MPOL_BIND","nodes":"0"}` inside `linux`.

* Omit `nodes` for `MPOL_DEFAULT` and `MPOL_LOCAL`. With no node specified, `MPOL_PREFERRED` selects local allocation.
* Use `"0"` or `"0-0"` for `MPOL_BIND`, `MPOL_INTERLEAVE`, `MPOL_PREFERRED`, `MPOL_PREFERRED_MANY` and `MPOL_WEIGHTED_INTERLEAVE`.
* The optional `flags` array can select `MPOL_F_STATIC_NODES` or `MPOL_F_RELATIVE_NODES`. [Linux balancing flags](https://github.com/gregkh/linux/blob/v6.12.113/mm/mempolicy.c#L1418-L1434) permit `MPOL_F_NUMA_BALANCING` with bind and preferred-many. The parser rejects duplicate flags and unknown fields.

Ordinary workloads can name the [calling thread](src/guest_schedule.blood) with zero or its own TID for `setpriority(PRIO_PROCESS)`, `sched_setscheduler` and `sched_setparam`. The last call accepts priority zero for normal, batch and idle policies without changing the host scheduler. A worker cannot use its group leader’s PID to change a different thread.

Under systrap and ptrace, [task creation](src/thread_policies.blood) copies the calling thread’s guest scheduling policy, session keyring membership and NUMA mode. A fork into a separate address space also copies the [memory bindings](src/trace_numa.blood). In notify mode, new tasks start with the OCI NUMA mode and first look up their scheduling and keyring settings on demand.

[Checkpoints](src/saved_numa.blood) preserve each thread's policy and each process's address bindings. Restore requires the same normalized initial policy. See the [single-node limits](COMPATIBILITY.md#syscall-behavior) before relying on policy inheritance or address reuse.

### Anonymous memory names

Applications can use [PR_SET_VMA](https://man7.org/linux/man-pages/man2/PR_SET_VMA.2const.html) with `PR_SET_VMA_ANON_NAME` on private anonymous pages even if the host lacks `CONFIG_ANON_VMA_NAME`. Supply a page-aligned address, a byte length and a printable ASCII name of up to 79 bytes. A null pointer clears the name. The [name table](src/vma_names.blood) rounds the length up to whole pages, merges adjacent equal names and keeps at most 512 ranges per address space. Threads share the table. The ptrace and systrap modes also copy it on ordinary fork and clear it on exec.

Read [`/proc/self/maps`](https://man7.org/linux/man-pages/man5/proc_pid_maps.5.html) to see `[anon:name]` entries. With names present, an ordinary read-only open of self, thread-self or the caller’s numeric alias gets a snapshot. A new open observes later updates. File names outside the private root prefix need a matching regular file in the guest tree. The supervisor checks up to 1,024 distinct paths per snapshot. The detailed `trace procfs ID` dump includes the same named ranges for each process, including paused guests. Kernel labels such as `[stack]` and `[heap]` take precedence. Shared mappings, other processes’ views, `smaps`, nonzero `openat2` resolution flags and separate thread groups sharing an address space have no virtual name support.

[Address reuse](src/mapping_change.blood) clears overlapping names and NUMA bindings for `munmap`, destructive fixed replacements and possible [mapping moves](https://man7.org/linux/man-pages/man2/mremap.2.html). In-place shrink retains attributes on the remaining pages. A move does not carry attributes to its destination. The supervisor sees the request before Linux completes it, so even a failed change can clear metadata. Concurrent replacement, heap resizing and System V shared memory replacement can leave metadata out of date. The metadata grants no access to memory.

### Private sysctls

Use `linux.sysctl` on a standalone bundle or on the sandbox owner. Members inherit these [pod settings](https://kubernetes.io/docs/tasks/administer-cluster/sysctl-cluster/#safe-and-unsafe-sysctls) and cannot override them. The [parser](src/network_sysctls.blood) accepts names from this list with dots or slashes as separators. It rejects mixed separators and duplicate aliases. Repeated keys in `sysctl`, `timeOffsets` and `annotations` fail validation even when the spellings use different JSON escapes. Use decimal values without leading zeros. Each value must use fewer than 4,096 bytes. The matching guest files in `/proc/sys` are read-only.

| OCI key | Value |
| --- | --- |
| `net.ipv4.ip_local_port_range` | Two space- or tab-separated port numbers in 1–65,535, lower first. |
| `net.ipv4.ip_unprivileged_port_start` | 0–65,535, at most the start of the ephemeral range. The runtime orders these two writes to satisfy the [Linux overlap check](https://github.com/torvalds/linux/blob/v6.12/net/ipv4/sysctl_net_ipv4.c#L59-L123). |
| `net.ipv4.ip_local_reserved_ports` | Comma-separated ports or inclusive ranges like `4000,50200-50259`. An empty string clears the list. |
| `net.ipv4.ip_default_ttl`, `net.ipv4.tcp_keepalive_probes` | 1–255. |
| `net.ipv4.tcp_keepalive_time`, `net.ipv4.tcp_keepalive_intvl`, `net.ipv4.tcp_fin_timeout` | 1–2,147,483 seconds. |
| `net.ipv4.tcp_syncookies` | 0, 1 or 2. |
| `net.ipv4.tcp_slow_start_after_idle` | 0 or 1. |
| `net.ipv4.tcp_notsent_lowat` | 0–4,294,967,295 bytes. |
| `net.ipv4.tcp_rmem`, `net.ipv4.tcp_wmem` | Three ordered [buffer sizes](https://docs.kernel.org/6.12/networking/ip-sysctl.html) in bytes, separated by spaces or tabs. Each must be at least 4,096, at most 16 MiB and no higher than the corresponding minimum, initial or maximum value in the new namespace. The initial size must be even. |
| `net.ipv4.ip_forward`, `net.ipv6.conf.all.disable_ipv6`, `net.ipv6.conf.default.disable_ipv6` | 0 or 1. |
| `net.ipv4.ping_group_range` | Two group IDs covering the sole mapped guest GID. [Linux requires mapped endpoints](https://github.com/torvalds/linux/blob/v6.12/net/ipv4/sysctl_net_ipv4.c#L150-L187), so the effective range contains just that GID. A range excluding it fails launch. |
| `net.core.somaxconn` | 0–2,147,483,647. |
| `kernel.msgmax`, `kernel.msgmnb`, `kernel.msgmni` | [Message queue limits](https://man7.org/linux/man-pages/man2/msgctl.2.html) for bytes per message, bytes per queue and queue count. The respective ranges are 0–8,192, 0–16,384 and 0–256. |
| `kernel.sem` | Four space- or tab-separated [semaphore controls](https://man7.org/linux/man-pages/man2/semctl.2.html). In order, these limit semaphores per set, total semaphores, operations per batch and sets. The respective ranges are 0–32,000, 0–8,192,000, 0–500 and 0–256. |
| `kernel.shm_rmid_forced` | 0 or 1. With 1, Linux [removes System V shared memory](https://github.com/torvalds/linux/blob/v6.12/ipc/shm.c#L323-L339) in the private IPC namespace after the last detach. It also removes unattached segments when their creator exits. |
| `kernel.shmmax`, `kernel.shmall`, `kernel.shmmni` | [Shared memory limits](https://github.com/torvalds/linux/blob/v6.12/ipc/shm.c#L663-L670) in bytes per segment, pages in total and segment count. Each segment consumes whole pages, even if the last page is only partially used. |
| `fs.mqueue.queues_max` | Number of named and still-open unlinked [POSIX queues](https://man7.org/linux/man-pages/man7/mq_overview.7.html) in the IPC namespace. Zero prevents creation. |
| `fs.mqueue.msg_max`, `fs.mqueue.msg_default` | Maximum and default messages per queue. At least 1. |
| `fs.mqueue.msgsize_max`, `fs.mqueue.msgsize_default` | Maximum and default bytes per message. At least 128. |

[Standalone System V queues and semaphores](src/ipc_limits.blood) use the maximum of each range by default. The supervisor enforces the selected values for creation and operation requests and reports them through `IPC_INFO`, `MSG_INFO`, `SEM_INFO` and procfs. A shared pod uses its own [Linux IPC namespace](https://man7.org/linux/man-pages/man7/ipc_namespaces.7.html). Unspecified values retain the new namespace’s defaults. The owner can lower those limits and members inherit them.

[Shared memory and POSIX queue limits](src/ipc_sysctls.blood) can only be lowered from the new namespace’s defaults. Linux clips the default queue length and message size to the current maxima when creating a queue. `mq_open` works with or without an OCI `mqueue` mount. The mount provides a directory view. Guests can exchange messages with other members of the same pod. A [process checkpoint](#open-files-and-events) can include empty queues.

New checkpoints record the configured settings, including an empty map. Restore requires the same keys after separator normalization and the same string values in any order. This matters for sockets that use namespace defaults, shared memory across detach and [saved IPC objects](src/saved_ipc.blood). An image missing the sysctl field cannot be loaded with explicit IPC limits. `statefile --get=network_sysctls` and `--get=ipc_sysctls` count the explicit settings.

### CRI pods

[The CRI test](tests/cri.py) uses containerd 2.1.5, [crictl 1.33.0](https://github.com/kubernetes-sigs/cri-tools/releases/tag/v1.33.0) and a local layered image. Run as a non-root user. Supply a delegated cgroup v2 parent with CPU, memory and PID controllers enabled. The test creates a dedicated child, enables its controllers, and removes the test groups at exit.

```sh
python3 tests/cri.py --bin-dir /path/to/containerd/bin --crictl-dir /path/to/crictl/bin \
    --cgroup-root /sys/fs/cgroup/DELEGATED
python3 tests/cri.py --bin-dir /path/to/containerd/bin --crictl-dir /path/to/crictl/bin \
    --cgroup-root /sys/fs/cgroup/DELEGATED --cni-dir /path/to/cni/bin --platform ptrace --proxy shared --private-writes
```

The test starts a sandbox process and two members using the CRI plugin. It checks shared memory, [pod sysctls](#private-sysctls) in both members, namespace identities, logs, synchronous and streamed exec, attach, container and pod statistics, resource updates, recovery after a daemon restart and cleanup. `--snapshotter overlayfs` selects the rootless overlay snapshotter. Without plugins the test uses CRI network mode `NODE` to skip CNI inside the disposable namespace. The shim still creates a private loopback network. It provides no access to the node network. The streaming checks use SPDY. With these releases, `crictl exec -r websocket` got HTTP 403 during [protocol negotiation](https://github.com/containerd/containerd/issues/11136).

* Enable `BVISOR_SHIM_SANDBOXES=true`. Use CRI PID mode `CONTAINER` and IPC mode `POD`. The three [namespace references](https://github.com/containerd/containerd/blob/v2.1.5/internal/cri/opts/spec_opts.go#L322-L354) for each member must all name the sandbox PID reported by its shim.
* Set the CRI cgroup parent to the exact cgroupfs path under `/sys/fs/cgroup` selected by `BVISOR_SHIM_CGROUP_ROOT`, omitting that mount prefix. Use a dedicated parent per test pod. [Pod metrics](https://github.com/containerd/containerd/blob/v2.1.5/internal/cri/server/sandbox_stats_linux.go#L127-L144) include every task in that subtree. The shim has a single parent setting per daemon.
* `--proxy shared` and `--proxy exclusive` test the FUSE worker. Add `--private-writes` to give one member a writable root and writable copies of its generated `/etc` files with `BVISOR_SHIM_OVERLAY=all:memory,size=8M`. With either FUSE or `all:memory`, the sandbox creates a private [64 MiB tmpfs](src/shim_memory.blood) for the generated `/dev/shm` mount. The owner sees it read-only and members share write access. The test checks that the daemon's backing directory stays empty. Direct mode without private volumes uses containerd's shared memory directory.
* The [CNI relay](src/shim_cni.blood) requires `BVISOR_SHIM_NETWORK=cni`, containerd's `netns_mounts_under_state_dir=true`, permission to enter the pod network and access to `/dev/net/tun`. The test uses the `ptp`, `loopback` and `static` binaries from [CNI plugins 1.7.1](https://github.com/containernetworking/plugins/releases/tag/v1.7.1). The CNI test also needs Python 3.12 or newer and the guest tools `/usr/bin/socat`, `/usr/bin/getent` and `/bin/bash`. It checks the TCP source address, CRI port forwarding, and UDP and TCP name resolution before and after a daemon restart. Add `--dual-stack` to give the pod both address families and exercise the resolver over IPv6. The pod address belongs to the relay. Guests see the usual private TUN addresses. The [destination restrictions](#networking) apply by default. Automatic access to private service addresses and CNI host port mappings are unsupported.
* For a private [cluster DNS server](https://kubernetes.io/docs/concepts/services-networking/dns-pod-service/), set `BVISOR_SHIM_CNI_DNS=10.96.0.10,fd12::53` on the daemon and configure the pod's nameservers in CRI. The [relay](src/cni_dns.blood) accepts up to three distinct numeric addresses in [RFC 1918](https://www.rfc-editor.org/rfc/rfc1918.html#section-3) or `fd00::/8` [locally assigned IPv6 space](https://www.rfc-editor.org/rfc/rfc4193.html#section-3.1). This grants every CNI pod UDP and [TCP](https://www.rfc-editor.org/rfc/rfc7766.html#section-5) access to port 53 at those addresses. It does not change `/etc/resolv.conf`. Leave the list empty to deny this access.
* For private [ClusterIP services](https://kubernetes.io/docs/concepts/services-networking/service/#type-clusterip), set `BVISOR_SHIM_CNI_SERVICES=tcp://10.96.0.7:8443,udp://[fd12::7]:8125` on the daemon. Add `io.bvisor.cni.services` to `pod_annotations` in containerd's runtime configuration. In the pod annotation of that name, request a subset such as `tcp://10.96.0.7:8443`. Both lists default to empty and accept up to 32 distinct [endpoints](src/cni_services.blood) in the same address ranges as private DNS. Unknown requests fail launch. All members share the resulting access. The CNI test uses local addresses in a disconnected namespace and checks allowed and denied traffic across a daemon restart.
* To use [CRI port forwarding](https://github.com/containerd/containerd/blob/v2.1.5/internal/cri/server/sandbox_portforward_linux.go#L54-L74) with the relay, set `BVISOR_SHIM_CNI_FORWARD=8080,9090` on the daemon. Each pod gets [listeners](src/mapped_ports.blood) on the CNI network’s IPv4 loopback for the listed TCP ports. Run `crictl port-forward POD_ID 18080:8080` to reach a guest service listening on 127.0.0.1 port 8080. At most 32 ports and 64 concurrent streams per pod are supported. The default is empty. If the worker cannot bind every requested port after dropping capabilities, startup fails.
* To accept TCP connections on a pod IP, set `BVISOR_SHIM_CNI_INGRESS=8080,9090` on the daemon, add `pod_annotations = ["io.bvisor.cni.ingress"]` to its [bVisor runtime configuration](https://github.com/containerd/containerd/blob/v2.1.5/internal/cri/config/config.go#L92-L94), then request one or more permitted ports in the [pod annotation](https://github.com/containerd/containerd/blob/v2.1.5/internal/cri/server/podsandbox/sandbox_run_linux.go#L191-L196) `io.bvisor.cni.ingress` with a value such as `8080`. A request outside the list fails launch. With no request the pod has no ingress listeners. Both lists accept up to 32 TCP ports. The [worker](src/cni_ingress.blood) binds the primary IPv4 address of the pod’s `eth0` and the supervisor connects to the same port on 192.0.2.2. A guest service must bind that address or 0.0.0.0. Forwarding and ingress share a limit of 64 active streams. Add `--ingress` to the CNI test to exercise both paths.
* [IPv6 ingress](src/cni_ingress6.blood) uses its own daemon list `BVISOR_SHIM_CNI_INGRESS6=8080,9090` and pod annotation `io.bvisor.cni.ingress6`. Add this key to `pod_annotations` as well. Each list accepts up to 32 TCP ports and defaults to empty. The pod needs one eligible global or `fd00::/8` address on `eth0`. Bind the guest service to `2001:db8::2` or `::`. The same 64-stream limit covers both families. Use `--dual-stack --ingress` in the CNI test for a pod with both address families.

## How execution works

1. The client validates the bundle and creates a private state directory containing a locked `.lock` file with a Unix control socket. The supervisor owns the lock through the final atomic state update. Controllers transfer descriptors with SCM_RIGHTS.
2. The supervisor maps one UID and GID for the standalone CLI or a bounded range for the [Docker shim](#docker-configuration), sets up private namespaces and stages mounts. The required workers fork before the guest PID namespace is created. Init mounts a PID-only procfs and applies path restrictions. Each task pivots into the prepared root, detaches the old root, applies its credential policy, sets no-new-privileges and installs a [Landlock filesystem policy](src/confinement.blood) and classic BPF syscall filter. The supervisor compiles the optional [OCI seccomp profile](src/policy.blood) once for init and exec. The `features` command lists supported actions, comparison operators and filter flags. [Each worker role](src/workers.blood) has a separate syscall allowlist. When enabled, the [FUSE decoder](src/guest_fuse_worker.blood) starts during filesystem setup and must confirm confinement before the supervisor creates init. On a fresh launch the supervisor prepares the proc directory index and queue snapshot mount while init sets up its own restrictions. Restore prepares the proc index earlier to reopen saved directories. A [dedicated launcher](src/exec_launcher.blood) joins the supervisor’s [private mount tree](src/supervisor_root.blood) and handles subsequent exec requests through a private socket. Before releasing the workload the supervisor [drops mount, credential and process creation privileges](src/supervisor_filter.blood) and waits for the launcher to confirm its own confinement. The supervisor remains each task’s parent and receives its pidfd and startup socket before releasing it.
3. The event loop polls pidfds, worker connections, the control socket, cgroup notifications and seccomp listeners. Filter lifetimes extend across fork and exec. The exact set of notifications depends on the platform, workload and tracing configuration. Inspect it with `runb help syscalls`. Systrap and ptrace handle exec and vfork through tracing and add capability and UTS notifications. Supervised calls include `shutdown(SHUT_WR)` and isolated UDP `getsockopt` and `setsockopt` in `--network=none`. EROFS adds two for filesystem statistics. These cover opens, file metadata, link targets, extended attributes, access checks, guest filesystem synchronization, socket creation, [PTY controls](src/pty_control.blood), a record of thread, signal, interval timer and POSIX timer registrations for checkpoints, system identity, [single-ID credential operations and parent-death signals](src/credentials.blood), self pidfd duplication, same-process memory transfers, native AIO, [guest scheduling attributes](src/guest_schedule.blood), CPU and [NUMA](src/numa.blood) queries, [session keyrings](src/keyrings.blood), System V message queues and semaphores. `help syscalls` describes the base filter. Linux still schedules the threads, manages memory, delivers signals, implements futexes and transfers ordinary file data. Blood tracks the [task lifetime](src/application_tasks.blood) through fork, thread creation, exec and exit. It handles selected [process controls and limits](src/application_controls.blood), [thread registrations](src/application_registration.blood), [scheduling queries](src/application_scheduler.blood) and nonblocking [waits](src/application_wait.blood) on known live children.
4. The [dispatcher](src/vfs.blood) checks guest FUSE and synthetic files first. On standalone direct and proxy mounts the [application VFS](src/application_vfs.blood) resolves ordinary path metadata, access checks, links and common opens using the listener’s guest root and pinned directory handles. The [file worker](src/file_worker.blood) applies filesystem restrictions to write opens, name changes and ordinary file and FIFO creation. [Metadata changes](src/file_metadata.blood) carry a single handle and checked mode, ownership or timestamp values. Every open gets its own offset. The [descriptor dispatcher](src/application_descriptors.blood) verifies the open description on each operation, including after a rename, unlink or descriptor reuse. The [file table](src/file_table.blood) shares aliases across fork, distinguishes shared and copied tables and tracks which aliases survive a replacement, unshare or exec. A close drops the reference for that slot. Blood creates [eventfd, epoll and timerfd handles](src/application_poll.blood) with Linux readiness backing. It translates absolute timerfd deadlines from the guest time namespace. Docker keeps inotify accounting under the caller's identity. [Watch and lock handling](src/file_watch.blood) preserves epoll registrations across aliases and slot reuse. [Stream controls](src/file_streams.blood) handle byte counts and nonblocking mode without keeping pipes open. [Memory files](src/file_memory.blood) and their aliases share seals and [byte-range locks](src/file_record_locks.blood). For [positional I/O](src/file_position.blood), Blood copies bounded private-file reads and eligible writes. `vfs_watch_operations_total` and `vfs_positioned_total` count completed operations. [Thread group state](src/application_groups.blood) tracks subreaper settings and interval timers. [Signal tables](src/application_actions.blood) preserve restored dispositions across fork and distinguish shared handlers from private copies. [Wait selection](src/application_wait.blood) distinguishes threads, ordinary children and children with alternate exit signals. `task_completions_total` counts successful process and signal requests answered by Blood. See the [remaining Linux operations](SECURITY.md#how-much-runs-in-linux). For [Docker](src/docker_file_actor.blood), the worker matches the calling thread’s filesystem identity and AppArmor profile. Changing file access rights or group membership replaces its worker child. Operations without a matching context run in the task. Explicit gofer options can select a separate worker. With `--directfs=false`, the [proxy](src/proxy.blood) serves the configured lower filesystems through FUSE. The [mounted tree](tests/mounted_metadata.py) supplies the same lookups, descriptor tracking and private file operations in both modes. The file worker can write to guest memory layers. The proxy keeps its read-only source tree in a separate process. Selected procfs and sysfs reads use sealed, non-executable memfds.
5. Standalone sandboxes have Blood implementations of [System V message queues](src/messages.blood) and [semaphores](src/semaphores.blood). Blocking operations remain in the event loop. The supervisor handles interrupted waits, timed operations, atomic batches, exit-time undo adjustments and IPC removal. Private workloads see queue sender and receiver IDs and semaphore `GETPID` in [the reader’s PID namespace](tests/ipc_views.py). A parent can see a nested process’s outer PID after the process exits. A child started with `exec --new-pidns` sees zero for processes in a parent or sibling namespace. Traced threads share a [process identity](tests/ipc_senders.py) until the group exits or execs. Shared sandboxes use their Linux IPC namespace so processes served by different supervisors see the same objects. Private applications use [Blood IDs and permissions](src/system_shm.blood) for System V shared memory on all three backends. Docker’s notify backend requires a verified IPC worker for this path. Linux attaches and detaches segments. A separate [Docker IPC worker](src/docker_ipc.blood) creates anonymous backing and starts short-lived children for POSIX queue names under the requesting identity. The [procfs view](src/shm_proc.blood) reports `shmmax`, `shmall`, `shmmni` and a standalone `/proc/sysvipc/shm` table with guest PIDs. The notify backend keeps up to 1,024 [attachment authorizations](src/shm_attachments.blood) until the same thread enters another shared memory call or a thread pidfd confirms exit. It returns `EAGAIN` if all slots remain occupied or an in-flight attachment could select a recycled ID. The `shm_status_queries_total` metric counts successful `shmctl` status and information replies from Blood.
6. Guests can create ordinary files and FIFOs in writable guest trees. While a virtual FUSE mount exists, `mknod` and `mknodat` return `EOPNOTSUPP` for those types throughout the sandbox. The runtime restricts `copy_file_range`, `splice`, `tee` and `sync_file_range` by flags. For [anonymous pipes](src/file_pipes.blood), Blood tries one transfer of at most 64 KiB between two verified endpoints. Linux retains blocking waits and broken-pipe signals. File-to-file copies have separate offset and size checks. The [supervisor](src/sync.blood) handles `sync` and `syncfs` for supported volatile filesystems. These calls cannot flush a host filesystem. Use `fsync` on the relevant file for persistent storage. Guest scheduling changes target the calling thread only. The [compatibility notes](COMPATIBILITY.md#syscall-behavior) list the supported selectors.
7. Blood presents a single memory node, including `/sys/devices/system/node/node0`. Guests can set per-thread defaults and policies for mapped address ranges. These settings affect the reported policy only. They never move host pages. Empty session keyrings are private to each supervisor. Guests can create, join, describe and change permissions on them. The runtime provides no key payload storage.

See [the filter](src/filter.blood), [supervisor](src/supervisor.blood), [syscall handlers](src/kernel.blood), [filesystem worker](src/vfs.blood), [namespace setup](src/namespace.blood) and [transport](src/transport.blood). The [Linux seccomp notification API](https://man7.org/linux/man-pages/man2/seccomp_unotify.2.html) describes the constraints around continuing calls with guest pointers. No pathname access check relies on a second, unchanged read of guest memory.

### Process creation

bVisor targets Linux hosts and cloud VMs where nested virtualization may be unavailable. All execution backends and default isolation mechanisms must work without KVM or access to `/dev/kvm`.

Standalone, Docker and containerd use [systrap](#systrap-compatibility) by default. `--platform=auto` selects it too. Launch requires permission for the supervisor to trace its own children. A failed attach aborts startup. The explicit `--platform=notify` backend uses seccomp notifications alone and returns ENOSYS for `clone3` so libc can fall back to scalar `clone`. All backends support ordinary forks and pthreads.

`--platform_device_path` accepts comma-separated `platform=path` pairs or, with a fixed platform, a single path. For example, `--platform=auto --platform_device_path=kvm=/dev/kvm` selects systrap here. All three platforms run without opening a platform device. `--kvm-use-cpu-nums` has no effect and selecting KVM fails.

Use `./runb do python3 -ISB - < tests/clone3.py` to exercise the [clone3 translator](src/clone3.blood). The concurrent guest test needs `cc` to compile a small helper that exits the child before it can [reenter the interpreter](https://docs.python.org/3.13/c-api/init.html#cautions-about-fork). It needs permission to trace the supervisor’s own workload. It handles process and thread creation, child stacks, TLS, child TIDs, parent TIDs and pidfds. One [clone3](https://man7.org/linux/man-pages/man2/clone.2.html) request can ask for both outputs using separate addresses. The [event loop](src/ptrace_platform.blood) follows descendants and nested exec jobs. The launch policy still applies, including both the original `clone3` and translated `clone` rules in an OCI seccomp profile. Guest access to ptrace stays disabled.

Both systrap and ptrace add stops at process creation, exec and signal delivery. It can change scheduling and signal timing. Without a freezer cgroup, `pause` holds each thread at a tracing stop, shown as `t` by `debug --ps`. Checkpoint requests during creation or signal delivery can fail with a retry message. See [compatibility limits](COMPATIBILITY.md#syscall-behavior) before selecting a platform.

The [memory writer](src/init_memory.blood) matches the syscall listener and thread ID against unreaped direct children for synchronous replies such as `uname`, CPU information and synthetic metadata. Linux checks write permissions in `process_vm_writev`. Multi-page writes also require a complete writable range check. Only init’s read-only maps descriptor can be cached. Systrap and ptrace discard it on exec or exit. The notify backend retires it before an exec attempt. Other threads, nested PID namespaces and queued requests use separately pinned address spaces.

### Systrap compatibility

The [Blood application kernel](src/kernel.blood) handles operations that need guest state or private copies of arguments. Its [filter](src/filter.blood) answers fixed decisions in Linux before waking the supervisor. Systrap uses ptrace for lifecycle events and `clone3` translation. It shares the ptrace backend’s pause, UTS and ring support.

* For a single mapped ID, the [credential filter](src/systrap.blood) checks every argument to `setuid`, `setgid`, `setreuid`, `setregid`, `setresuid` and `setresgid`. It returns success for unchanged IDs and EINVAL for unmapped ones. It can answer `setfsuid` and `setfsgid` inline when the previous ID is zero. Other results use notifications. Docker uses real credentials in its bounded namespace. On traced backends [Blood](src/docker_changes.blood) resolves requests from the calling thread’s verified credentials. It checks saved and filesystem IDs before treating an update as a no-op. Linux commits actual changes and Blood verifies the result before the thread resumes.
* An inherited or OCI seccomp filter, startup tracing, `--strace` or coverage routes setters through notifications so earlier policies and requested observations still apply. Start with `--systrap-disable-fast-path` or `--strace` to trace all setters live. A session that would miss events fails at creation.
* `--systrap-disable-fast-path` also traps `getuid`, `getgid`, `geteuid` and `getegid`. These normally use the kernel's namespace mapping. Run `--platform=systrap --systrap-disable-fast-path help syscalls` to inspect the policy. Both trapped reads and writes support coverage, `--strace` and live filtering.
* [gVisor systrap](https://gvisor.dev/docs/architecture_guide/platforms/) uses a different interception mechanism. Here, the Blood supervisor handles stops outside the application, leaving the guest's signal mask, `SIGSYS` handlers and executable code alone. `--systrap-disable-syscall-patching` explicitly requests this last property, which is always in effect. Other syscalls retain the ptrace platform's notification and Linux paths.

### Process groups and sessions

Blood reads the [current parent](src/application_lineage.blood) for each `getppid()` outside PID 1. A thread can reuse the translated PID from its previous query only if the same parent generation is still present. After adoption by a subreaper, the next query sees the new parent in the caller's PID namespace.

On systrap and ptrace, a [child subreaper](src/application_subreaper.blood) setting belongs to the thread group. Blood records `PR_SET_CHILD_SUBREAPER` after the calling thread returns successfully from Linux. A fork clears the setting in the child. Exec preserves it. Overlapping changes leave `PR_GET_CHILD_SUBREAPER` in Linux until a single setter succeeds on its own. Checkpointing also requires an unambiguous setting. Linux adopts orphaned children and delivers their exit signals.

A [parent-death signal](src/application_death.blood) belongs to one thread. On systrap and ptrace, Blood checks the current thread group and its generation before allowing a descendant to register a signal. It stores the setting only after Linux confirms the change. Linux delivers the signal when the creating thread dies, even if another thread in the parent process is still running. A direct launch or exec job has a virtual setting so the runtime can keep its native `SIGKILL` on supervisor exit. Private namespace reapers and tasks with uncertain ownership cannot change the setting.

On the notify backend, the [initial standalone leader](src/notify_parent.blood) can also set or clear its guest value. Blood checks the initial listener, thread group and supervisor’s pinned process before accepting the change. A worker that replaces the leader during exec takes over its PID. Blood uses a read-only handle to the original address space to distinguish replacement from a failed worker exec. Competing execs or an address space shared with another process can make ownership ambiguous. In that case the leader can lose its override and a new setting may return `EPERM` until only one thread remains. Direct exec jobs, workers and Docker launch roots on notify keep their native settings.

On systrap and ptrace, Blood tracks [job membership](src/application_jobs.blood) across forks, execs and thread exits. The job and session IDs can outlive the original leader. Blood answers `getpgrp()`, `getpgid(0)` and `getsid(0)` from the calling process’s verified membership. If a parent and child race to change the child’s job, the next query reads the resulting IDs in the child’s PID namespace. Linux still checks peer access, commits group and session changes and delivers group signals. The [job control tests](tests/application_jobs.py) cover concurrent setters, worker exec and adopted children in a leaderless group.

### Observing child exits

A process supervisor can call `waitid(WEXITED | WNOWAIT)` to inspect a child's exit before reaping it. On systrap and ptrace, Blood keeps up to 256 [terminal statuses](src/application_exits.blood) from the sandbox tracer. An entry holds no descriptor and does not delay reaping. Birth of a new process or thread removes any previous status for that TID.

Before reporting an exit, Blood checks the pidfd, zombie state, parentage, wait class and exit code. It translates the PID in the caller's namespace and reads the child's real UID in the shared user namespace.

A supervisor thread can inspect its own exited children with `P_ALL`, `P_PGID` and `__WNOTHREAD`. Blood checks the thread that created the child and its current child list. After [adoption](src/application_exits.blood) by a subreaper or a surviving thread, a live child list can establish the new parent for stop and exit observations. A sibling in the same verified thread group can inspect a specific PID or pidfd without `__WNOTHREAD`. For an adopted child, Blood checks the caller’s list and, if allowed, the leader’s. Linux handles selection across other threads’ lists. The [wait tests](tests/application_waits.py) cover one thread observing an exit before another reaps it, adopted children in a leaderless process group and signal exits.

For repeated nonblocking [child polls](src/application_child_poll.blood) by positive PID, the supervisor keeps one private pidfd for that selector. Every poll checks the caller, the child and its generation, and current readiness. An exit or exec of either task drops the handle. Linux still arbitrates every consuming wait.

For a child that started at a clean fork stop, Blood can answer an empty nonblocking poll that requests stops, continuations or both. It checks the child’s live pidfd and verifies that the child has never received a job-control stop signal. Sending `SIGCONT` to a running child creates no continuation event. A stop signal or a worker invalidates the proof, even if the child catches the signal or resumes later.

After a group stop, Blood can report a pending continuation to the parent with `waitid(WCONTINUED | WNOWAIT)` by PID, pidfd, process group or `P_ALL`. For a direct child it checks the parent generation and the caller’s PID namespace and verifies a live `CLD_CONTINUED` event with a nonblocking, nonconsuming wait on the pinned child. The child can receive more signals and another waiter can still consume the event. If a worker initiated the stop, the continuation still belongs to the whole process. For children with up to 64 threads or a previous worker, Blood handles only continuation requests that exclude stops and exits. For group selectors Blood considers only the first matching child and checks group membership again on each request. Linux resolves uncertain selections and all consuming waits.

Blood can observe a [stopped child](src/application_stops.blood) with `waitid(WSTOPPED | WNOWAIT)`. It verifies the parent, a matching group stop for every thread and the child’s live, unconsumed stop code. A `WNOWAIT` request can combine stopped and exited children. Blood reports a verified stop or a released zombie. A sibling can still consume the event. For `P_ALL` and `P_PGID`, Blood checks only the first matching child on the caller’s list. Linux resolves other selections and stops involving more than 64 threads.

Blood can track [up to eight direct children](src/application_family.blood) of a fresh init. With one child it can reuse the private pidfd for nonblocking polls by process group or all children. With multiple children it can [select eligible jobs](src/application_selection.blood) without enumerating procfs on every poll. It checks each selected child’s live pidfd before reporting an empty poll. An absent group requires verified memberships and a live check on every recorded child.

Repeated waits on several children use a [set of up to eight private pidfds](src/application_job_poll.blood). Blood opens the set on the second poll and checks current membership and stop history on every call. Birth, exit, exec, a ready descriptor or a generation mismatch releases the set. Switching to a positive PID replaces it with the single-child slot.

A matching `wait4` return identifies the child by its namespace-visible PID. A blocking `waitid` can also confirm collection if only one child qualified. Blood checks creator and child generations and discards the receipt after an ambiguous group change. A wait requesting job events normally requires an uninterrupted history without stops. A verified zombie can also qualify if Linux had released its exit before the wait began. In this case the final exit takes precedence over a pending continuation. Once each direct child has a confirmed receipt, Blood can report `ECHILD` until the next birth.

A successful `waitid(WEXITED | WNOHANG)` returns zero both when the poll was empty and when it collected a child. Blood can distinguish these outcomes if it has already verified the [released exit](src/application_exits.blood) before allowing the call. This requires a single-threaded parent with an intact family and an exact PID or private pidfd. An all-child poll requires a single remaining child. A process-group wait can also identify a released child while other direct siblings remain live, provided each sibling belongs to a different group from the selected one and membership remains stable until the wait completes. For mixed job and exit requests, a group selector requires a single remaining child. An error or a resource-usage buffer prevents this receipt. Linux supplies the status and Blood never reads it back from the guest to decide whether the child was collected.

When Blood has already observed a released child with `waitid(P_PID, …, WEXITED | WNOWAIT)`, it can reuse the same private pidfd for the next collection. It rechecks the family, selector and both generations and requires a readable pidfd without a hangup. Every consuming wait discards the observation, including a failed status copy. A peek that blocked in Linux still requires fresh checks.

A direct child’s own single-threaded exec preserves its place in the family and any pending wait for that process. A worker, a descendant, parent or controller exec, PID reuse, or a ninth outstanding child ends this tracking. It stays off after restore and when the initial loader ran hooks.

The [wait selector](src/application_wait.blood) also handles nonblocking exit polls across jobs in a list of up to 64 children. It checks live parentage before reporting on adopted children. Linux handles consuming waits, blocking for future events, resource accounting, consuming stop events, continue events and any selection the supervisor cannot verify.

Blood [tracks child resource usage](src/application_usage.blood) across forks, threads and execs. A fresh process reports zero for `getrusage(RUSAGE_CHILDREN)` until a wait could collect a child. A `WNOWAIT` observation leaves the total unchanged. For exit-only `wait4` and blocking exit-only `waitid` on a positive PID, Blood tracks the [caller and child lifetimes](src/application_reaps.blood). It also tracks `waitid(P_PIDFD, …, WEXITED)` when the caller has a private descriptor table. Another thread sharing the table could replace the pidfd before the wait starts. It suspends this answer while a sibling might be collecting a child, then restores it after an interruption or empty `wait4` poll if no other collection was possible. The `bvisor_child_wait_receipts_total` metric counts confirmed collections of retained exits. Linux reaps the actual child and supplies the status. Linux supplies cumulative counters after a possible collection, at restore or when the initial OCI loader ran `startContainer` hooks. `RUSAGE_SELF` and `RUSAGE_THREAD` always use the current task’s live Linux counters.

The extra stop for `RUSAGE_CHILDREN` costs time. On one Linux/amd64 host, a systrap development build took 12.8 µs for a fresh group and 7.6 µs after a wait, up from 0.6 µs when Linux handled the entire call. In the same comparison, reusing the child pidfd cut repeated `waitpid(pid, WNOHANG)` polls from 28.6 to 12.7 µs. Each figure is the median of 16 runs of 3,072 calls pinned to one CPU.

### Signal waits

A worker’s first successful `getpid` or `gettid` lets Blood associate its [thread ID](src/application_peer.blood) with the worker’s current generation. Siblings can use that mapping immediately for `tgkill` and `rt_tgsigqueueinfo`. Otherwise Blood resolves the target in the sender’s PID namespace. It keeps one mapping per active worker and remembers each sender’s most recent target. Exit, exec and TID reuse invalidate the corresponding mappings.

For a positive target in another process, each sending thread can reuse its own most recent PID or TID lookup. Blood checks the receiver’s generation and, for a paired send, the exact thread group previously verified in that sender’s namespace. A different target, a missing group check or a new generation requires a fresh lookup. Linux still enqueues the signal under the caller’s credentials, preserves the sender and payload, and handles masking and coalescing.

For `kill(-pgid, …)`, a process group can outlive its leader. Blood can rule out a missing group by checking the caller’s own membership and every [direct child](src/application_selection.blood) against current membership and live pidfds. An incomplete family or a pending group change leaves selection to Linux. Each send still checks its payload and Linux verifies the target, credentials and security policy when it delivers the signal.

For Docker, Blood checks the sender’s real and effective UIDs against the target’s real and saved UIDs. A match or effective `CAP_KILL` can use [verified per-thread credentials](src/task_credentials.blood). An incomplete snapshot, an ongoing transition or `SIGCONT` requires live checks, including the session exception for `SIGCONT`. Linux checks the actual send again on the calling thread.

On systrap and ptrace, a validated `PTRACE_GET_SYSCALL_INFO` record provides all six syscall arguments. A send or wait can proceed without loading a full register image at entry. `bvisor_task_fast_stops_total` counts process and signal entries handled this way. The [fallback test](tests/outer_policy.py) denies this ptrace operation and checks that reading the full registers gives the same results.

Blood can answer `rt_sigaction` queries for a [verified installed disposition](src/application_actions.blood). The initial task must be alone when the setter enters and returns, with a private address space and no native AIO or io_uring contexts. After other tasks exit, the tracer checks the live tasks and address spaces at both stops and rejects any intervening birth or exec. An old unverified disposition stays unverified until the next successful update. The tracer checks that one private anonymous read/write mapping covered the entire input and that Linux accepted it. A setter invalidates the old record before Linux runs. A fork copies the table, `CLONE_SIGHAND` shares it, and exec replaces it. Unverified inputs and handlers with `SA_RESETHAND` keep their native query path. Linux still installs handlers and builds their signal frames.

On systrap and ptrace, Blood records the [pre-wait mask](src/application_receipts.blood) for each thread that enters `rt_sigtimedwait`. A thread can temporarily unblock signals while it waits. Blood confirms the delivered signal at the syscall exit before retiring that particular wait. A thread exit, exec or checkpoint interruption discards its record.

For `rt_sigprocmask` and the start of `rt_sigtimedwait`, Blood reads the stopped thread’s active mask. If an outer policy denies `PTRACE_GETSIGMASK`, Blood reads `SigBlk` from the same thread’s status. It never uses this fallback for a checkpoint inside a temporary wait. Mask changes still require `PTRACE_SETSIGMASK` or the existing guest signal policy. The [mask tests](tests/signal_masks.c) cover nested handlers, changes to return frames, nonlocal jumps and a denied setter.

Blood answers `rt_sigpending` from the calling thread’s live mask. If no blocked signal fits in the requested bytes, the answer is zero. Otherwise Blood reads both the private and shared queues in one [status snapshot](src/application_pending.blood). It also uses that snapshot if the outer policy blocks the ptrace mask query. The parser reads a short prefix first. If the complete masks do not fit or the field order differs, it uses the full status reader.

On systrap and ptrace, Blood can return `EAGAIN` for a [nonblocking signalfd read](src/application_signal_reads.blood) when the caller stops at `read` or `readv` with no private or shared signals pending. This holds even if a duplicate changes the descriptor mask. The supervisor never polls or reads the duplicate. Linux handles actual signal records, blocking waits and uncertain buffers.

An empty zero-timeout poll can complete in Blood. Linux arbitrates between competing waiters, handlers and `signalfd` readers, preserving the sender and signal payload. `bvisor_signal_wait_receipts_total` counts successful waits confirmed at syscall exit. Timeouts, interruptions, `signalfd` reads and polls answered in Blood do not increment this counter.

### POSIX timers

On systrap and ptrace, ordinary applications and Docker containers use a [Blood timer table](src/application_timers.blood). Threads share a table. A fork starts a new one and a successful exec clears it. Linux allocates and releases timer IDs in the caller, preserving resource accounting and the records in `/proc/self/timers`.

Blood answers queries for fresh disarmed timers. For `SIGEV_NONE`, it also handles `timer_settime`, `timer_gettime` and `timer_getoverrun` on realtime, monotonic, boottime and TAI clocks. It copies each setting once, translates absolute monotonic and boottime deadlines from the guest time namespace, and computes the next periodic expiry on demand. Disarming clears the interval. Some Linux kernels retain the most recently sampled expiry until its deadline. Others clear it immediately. Before confinement, each traced application supervisor checks the host behavior with one silent monotonic timer and deletes it. If that check is unavailable, Blood clears the expiry. Reading the remaining time or asking for the old setting advances an expired periodic timer to its next deadline. The [timer tests](tests/application_timers.py) cover aliased pointers, output faults, thread sharing and independent timers with the same ID after fork and restore.

The [clock handler](src/application_times.blood) resolves dynamic CPU clock IDs within the calling PID namespace for `clock_gettime`, `clock_getres` and `clock_nanosleep`. Thread clocks must belong to the caller’s group. A zero-duration sleep on the calling process’s CPU clock can finish in Blood. Traced applications also complete zero-length `nanosleep` and `clock_nanosleep` requests in Blood, along with expired absolute deadlines on the realtime, monotonic, boot and TAI clocks. [Sleep tests](tests/application_sleeps.py) cover offsets in both directions, signal interruption, invalid arguments and policy refusals. Linux handles blocking sleeps, signal interruption and the remaining duration. For traced applications [Blood handles explicit clock reads](src/application_clocks.blood) for realtime, monotonic, raw, coarse, boot, alarm and TAI clocks. Alarm reads require the same RTC support as [Linux](https://github.com/torvalds/linux/blob/v6.12/kernel/time/alarmtimer.c#L630-L661). The [fixed CPU clocks](https://github.com/torvalds/linux/blob/v6.12/kernel/time/posix-cpu-timers.c#L1486-L1517) share resolution checks with dynamic scheduler clocks. Blood reads process CPU time using the stopped task’s group. Per-thread CPU time stays in the caller. The [namespace test](tests/application_clocks.py) compares them with the vDSO and host bounds. The vDSO itself stays on the native fast path. Explicit `time` and `gettimeofday` calls use wall time. The obsolete timezone result is UTC. Filesystem timezone data and `TZ` still control libc’s local time.

The table holds up to 128 records per thread group. IDs can exceed 127 during normal execution. When the table fills, previously untracked IDs stay native until the next exec. After restore, Blood answers `timer_getoverrun` for verified one-shot signal timers. It reports zero time remaining for one-shot expirations the loader confirmed were pending. A new setting invalidates that knowledge. Linux still delivers timer signals, tracks periodic overruns and handles timers with unavailable metadata. Notify leaves all timers with Linux. [Checkpoint images](#experimental-process-checkpoints) have separate ID and clock limits.

### Guest hostname and domain name

By default, `--uts-namespace-policy=enforce` rejects a nonempty UTS namespace path in a root container’s OCI spec. For a launcher that supplies such a path, [`--uts-namespace-policy=ignore`](https://github.com/google/gvisor/blob/master/runsc/specutils/specutils.go) accepts a well-formed absolute path and uses the sandbox’s private UTS namespace. The runtime never looks up the path. The same option keeps namespace checks for sandbox members and all other namespace types.

A standalone `--platform=ptrace` or `--platform=systrap` guest can use [sethostname and setdomainname](src/guest_uts.blood) when the OCI process explicitly lists `CAP_SYS_ADMIN` in **bounding, permitted and effective**. This permission only changes the two guest UTS names. The runtime drops all Linux capabilities. [The security model](SECURITY.md) describes this distinction.

The new values appear in `uname` and subsequent opens of `/proc/sys/kernel/hostname` and `/proc/sys/kernel/domainname`. Existing open files keep the earlier contents. The launch files `/etc/hostname` and `/etc/hosts` stay unchanged. Each name accepts up to 64 bytes. Its visible prefix before the first NUL must be UTF-8.

[Namespace queries](src/guest_namespace.blood) support [NS_GET_NSTYPE](https://man7.org/linux/man-pages/man2/ioctl_nsfs.2.html) on open namespace descriptors. For example, `fcntl.ioctl(os.open("/proc/self/ns/uts", os.O_RDONLY), 0xb703)` returns the `CLONE_NEWUTS` bit. A task with the effective virtual UTS permission can [reselect](https://man7.org/linux/man-pages/man2/setns.2.html) its current UTS namespace by descriptor or via a pidfd for itself or its thread group leader. The supervisor never switches namespaces for this syscall.

The supervisor tracks the virtual permission per thread. A child inherits its creator’s current permission. Clearing the effective bit with `capset` suspends it. Dropping it from the permitted set makes the loss permanent for that thread and future descendants, including after exec. A new controller-launched exec job needs the grant in its own process configuration and the initial OCI configuration. Other capabilities, ambient and inheritable sets, shared sandbox changes and host administration are outside this implementation.

### Ordinary file operations

[Name changes](tests/file_name_signals.py) such as rename, link, unlink and directory creation complete at a synchronous stop on systrap and ptrace. Both directory descriptors stay pinned through the worker operation. A signal after the worker commits cannot cause a second attempt. The same protocol covers regular file and FIFO creation with mknod. On notify, the original task performs the change after ordinary policy checks.

[Open file status updates](tests/file_control_signals.py) use the same stop for eligible F_SETFL, FIONBIO and F_ADD_SEALS requests. This includes changing nonblocking mode across aliases of eventfd, timerfd, inotify, signalfd and epoll descriptors. A [byte-count query](tests/file_available.py) on an inotify queue reads the exact pending size without consuming an event. Signal delivery stays with the guest thread. The original task still performs operations outside the worker’s scope, including changes to asynchronous notification ownership. Sealing an already sealed file correctly fails even if a signal interrupted the first request.

For ordinary applications, the [descriptor table](src/file_table.blood) tracks aliases and per-slot close-on-exec flags. With a private table in a traced task, an unchanged flag setter can finish in Blood after checking that the slot still refers to the same open description. An actual flag change updates the task’s Linux table before Blood records the result. A range update invalidates the affected values. A fork copies the flags of a private table. While the table is shared, no task can reuse the cached flags. For unknown flags the supervisor reads the requesting task’s descriptor state and verifies the slot before caching it. The [flag tests](tests/file_flags.py) check inheritance and detachment of a shared table.

When the [last file-table peer leaves](tests/file_flags.py), Blood invalidates all remembered close-on-exec flags from that sharing period. The next F_GETFD on each surviving slot samples the task’s own descriptor state. Further queries can reuse that bit only at a register stop with a verified description and complete membership history. This does not grant new file access or promote the table to a private process identity.

For [anonymous pipes](tests/file_pipe_flags.py), Linux allocates the pair in the caller’s table and copies out both numbers. At a successful return stop, Blood checks both numbers against the private table and records the pair with a shared `O_PATH` handle. It uses the creation flags when the pair matches the predicted reader and writer slots, saving two reads of `fdinfo`. Otherwise it checks the live flags on each end. Either end can also enter the table on the first flag query. Blood can answer `fstat` from the pinned pipe inode without keeping a reader or writer open. The counters `vfs_pipe_pairs_total` and `vfs_pipe_stats_total` track these operations. The supervisor checks the live slot’s file type, inode and unique mount ID before reusing a flag. Both ends share an inode, so a replacement invalidates the destination flag even when the inode stays the same. This handle keeps neither end open. Tests cover the last writer closing, the last reader closing, replacement by the opposite end, fork, unshare and exec. `vfs_pipe_flags_total` counts verified flag queries and unchanged `F_SETFD` operations.

Traced guests can [resize a new pipe](tests/file_pipe_size.py) with `F_SETPIPE_SZ` up to 1 MiB. Blood must see the predicted pair appear in a private table with at most 256 previously open descriptors and no active asynchronous I/O contexts. A verified duplicate or fork can keep this permission. Inherited host pipes, restored pipes without a creation record and shared tables cannot use it. Linux [rounds the requested capacity](https://man7.org/linux/man-pages/man2/F_GETPIPE_SZ.2const.html) and enforces occupancy and per-user limits in the caller.

A [descriptor search](tests/file_search.py) with `F_DUPFD` or `F_DUPFD_CLOEXEC` can start at any valid minimum, including zero. For ordinary sources outside the virtual range, the tracer lets Linux choose an empty slot atomically. It records the result and its close-on-exec flag only after checking the new slot against the retained source description. A source in the virtual range still goes through FUSE and socket dispatch.

On traced platforms, [descriptor allocation and close](src/file_lifetime.blood) also use a register stop when the OCI policy leaves the unused sixth argument free. For ordinary slots, `dup` and zero-minimum searches use the same allocation and alias checks as a nonzero minimum. The listener still handles source slots in the virtual range and live FUSE device aliases. [Linux returns the installed descriptor](https://github.com/torvalds/linux/blob/v6.12/kernel/seccomp.c#L1021-L1032) when atomic placement succeeds. A cancelled notification that reports `ERESTARTSYS` before placement can [restart after the handler](https://github.com/torvalds/linux/blob/v6.12/arch/x86/kernel/signal.c#L248-L261) even without `SA_RESTART`. An explicit error or a completed allocation is final. Ordinary closes proceed under the tracer even in all-slot mode. Live FUSE handles still use interruptible flush notifications. Blood never retries close. The [timer test](tests/file_lifetime.py) checks slot reuse and signal masks throughout repeated calls.

[High descriptor tests](tests/file_high_slots.py) exercise file slots inside and above the virtual descriptor range. With traced file tables, `dup2` and `dup3` observe atomic replacements across low slots and slots 1024 or higher. Either operand in the virtual dispatch range still requires a listener check. An ordinary file keeps its description across a duplicate, even if its new slot is also eligible for FUSE or socket dispatch. Blood verifies which description the slot holds on every use, including unchanged close-on-exec setters and repeated flag queries. The ioctl setters preserve `EBADF` for path-only handles. The counter `vfs_high_owned_total` counts verified file table hits in slots 512 and above, which are also part of `vfs_owned_total`.

On an eligible [traced socket stop](src/high_socket_stop.blood), a file in slots 512 through 1023 can receive the same scalar and vector service as a low slot. Blood checks a retained file against the live slot. When no file matches, it pins a descriptor once and keeps that same reference through classification and transfer. A temporary pipe endpoint is released before the task resumes. `vfs_high_transfers_total` counts completed file, counter and pipe operations here. The [interruption test](tests/file_interrupts.py) checks the exact sequence and offset for each byte under repeated timer signals.

For [position and directory operations](src/file_offset_filter.blood), ordinary files in those same slots can complete a seek, positioned write, vector transfer or directory read while the calling thread is stopped. When a FUSE session may own the descriptor, Blood sends the original operation through the listener and preserves every flag in the low word of argument six. An OCI rule inspecting that argument keeps the high slots on the listener from the start. The [directory test](tests/file_dir_signals.py) alternates two descriptors sharing one cursor while a timer repeatedly interrupts the reader.

The [startup socket](src/guest.blood) may occupy a high slot while restoring a large descriptor table. Six-byte recvfrom calls with zero flags and null address arguments still reach the listener. Only the verified startup socket can receive the launch message before the first exec. A workload making the same request goes through ordinary socket dispatch.

On Linux/amd64, the tracer reads the [syscall record](https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/ptrace.h#L69-L95) with its original number, arguments and seccomp tag. It requests full registers when it must edit a return value or save a pending call. With this request unavailable the tracer verifies the event and registers separately. The [integration suite](tests/integration.py) exercises both paths under an outer policy.

[Standard stream transfers](tests/file_stdio.py) use the same stopped descriptor checks on slots 0 through 2 as on other ordinary files. A shell can redirect a pipeline to a private file or an anonymous pipe. The worker holds a pipe end only for one operation. TTYs, external writable files and blocking waits stay with the caller. Writes still require a shared accounting domain. The all-slot compatibility path keeps its existing notification rules.

A shell redirecting standard input or output can replace a descriptor and close the source on the next call. Blood checks the replacement at the next stop of a solitary task. It keeps an immediate return stop for shared tables and pending queue notifications. [Directory handles](src/directory_open.blood) support no-follow directory opens and unnamed file creation on private tmpfs. The worker receives one pinned directory and opens a fixed dot path.

For a [directory listing](tests/file_dirents.py), Blood reads one batch of up to 64 KiB on the shared directory description. Both [Linux amd64 layouts](https://github.com/torvalds/linux/blob/v6.12/fs/readdir.c#L244-L392) use the same record lengths. Blood builds legacy records from the modern format, preserving raw filename bytes, inode numbers and opaque directory offsets. A program can alternate calls on duplicated handles without a second read or seek.

[Path-only file tests](tests/file_pathfd.py) check two independent opens, duplication, fork, unlink and replacement. Under the same mount and table limits as a directory, a linked regular file or symlink opened with `O_PATH` can enter the table on a metadata read, update or descriptor comparison. The original description keeps its access mode. Mode, ownership and timestamp updates with `AT_EMPTY_PATH` still select the requesting thread’s current filesystem credentials.

[Directory descriptor tests](tests/file_dirfd.py) exercise relative operations after a rename, replacement, fork and concurrent changes. A private table can acquire the guest’s `O_PATH` directory on first use when it belongs to a known private tmpfs or the [disposable root overlay](tests/file_overlay_paths.py). The mount ID must match the listener’s pivoted root for an overlay. Blood checks that the live slot still holds that open description on every reuse. `AT_EMPTY_PATH` and `fstatfs` also use a verified table entry when available.

[Directory streams](tests/file_directory_stream.py) opened with caller-specific flags such as `O_NOATIME` keep those flags and their cursor. The first descriptor operation or relative lookup can retain the exact readable description under the same mount and table checks. `vfs_directory_stream_imports_total` counts these acquisitions separately from path-only references. A detached directory or external volume is ineligible for import.

A concurrent rename can interrupt a confined path walk. For read-only path pins, the resolver retries [openat2](https://man7.org/linux/man-pages/man2/openat2.2.html) up to three times on `EAGAIN` with the same directory, name and constraints. Cache-only lookups return the first result.

The [parent lookup tests](tests/file_parent.py) exercise moves, non-UTF-8 names and scoped opens. An unscoped relative lookup can advance through up to eight `..` components on a private tmpfs or disposable root. Blood resolves intervening directories even for paths such as `child/../../data`. The checks work with temporary and retained directory pins. Each step pins the proposed parent from the guest root and reopens the original directory beneath it. A matching mount and inode establish the relationship. `vfs_parent_steps_total` counts these verified steps.

For traced tasks with a known private filesystem context, the supervisor reuses one [current directory](src/application_cwd.blood) handle across relative lookups. Fork and clone without `CLONE_FS` preserve eligibility. A shared context always requires a fresh handle. Directory changes, exec and exit invalidate the affected pin. Relative operations use the pinned directory even after a rename. The [vector tests](tests/file_vectors.py) exercise shared offsets, concurrent alias writes and short transfers at page boundaries. Blood checks anonymous writable mappings before advancing a read offset. A partial fault, a shared address space or an uncertain mapping can require the caller’s native copy.

Read-only and writable [synchronous opens](tests/file_sync.py) preserve `O_DSYNC` and `O_SYNC` across creation, reopening, unnamed files and flag changes through an alias. Blood checks the returned status bits, including [Linux normalization](https://github.com/torvalds/linux/blob/v6.12/fs/open.c#L1209-L1216) of the high synchronization bit.

[Durability tests](tests/file_durability.py) cover files, directories and slot replacement. On a verified memory mount, Blood completes `fsync`, `fdatasync` and `sync_file_range` without issuing disk writeback. The counter `vfs_file_syncs_total` includes these successful calls. A persistent volume retains its own durability behavior.

[Large write tests](tests/file_large_writes.py) check both sides of the 8 KiB and 64 KiB boundaries. For private memory files with shared memory accounting, standalone applications can write a copied vector of up to 1 MiB in one operation. Docker keeps its 8 KiB worker limit. A partial input fault or a file size limit leaves the original operation in the calling task.

[Large synchronous reads](tests/file_bulk.py) can also transfer up to 1 MiB directly into an unreaped leader’s address space on eligible memory files. Blood reads into a private buffer, then scatters only the returned prefix to page-bounded destinations. Current-position reads also require exclusive use of the address space. Requests exceeding 1,024 page ranges stay in the caller. The separate queue, pipe, overlay and Docker worker limits are unchanged.

[Allocation tests](tests/application_file_io.py) check reservations with and without file growth, existing data, aliases, seals and `SIGXFSZ`. A standalone worker can handle a reservation of up to 64 KiB on a private memory file if memory charging is shared and file size is unlimited. The supervisor and worker both check the mode and signed range.

A writable file on the [disposable root](tests/file_upper.py) can be resized or locked through a duplicate even after unlink. Blood checks the open description for each call. An eligible read-write file can also supply range copies, file sends and splices. Destinations may be write-only. The tests check offsets, lock conflicts and the contents of the underlying image and a persistent bind.

On a disposable memory root, [writable file descriptions](tests/file_upper.py) can use the same bounded transfer paths. [OverlayFS copies data to the upper layer on a write open](https://docs.kernel.org/filesystems/overlayfs.html#non-directories). Blood verifies the listener’s actual root mount and the access mode on the pinned description. A read-only open of the same file, or a bind mount over the path, remains independent. Reads on a read-write description can transfer up to 64 KiB. Writes go through the file worker and require shared memory charging, an unlimited file size and at most 8 KiB. The counter `vfs_upper_transfers_total` includes reads and writes completed through this path.

[Anonymous file creation](tests/file_tmp_overlay.py) on the disposable root uses the identity worker for `O_TMPFILE` through both `openat` and `openat2`. [OverlayFS creates the new file on the upper layer](https://github.com/torvalds/linux/blob/v6.12/fs/overlayfs/dir.c#L1271-L1296). The file remains unnamed, follows the caller’s umask and is counted in `vfs_upper_tmpfiles_total`.

For a tmpfs image, the exact lower directory and the disposable upper layer are both memory backed. Blood can then handle reads up to 64 KiB on a read-only description without deciding which layer currently supplies the data. The original descriptor follows Linux copy-up, shared offsets and unlink semantics. `vfs_image_reads_total` counts these reads separately. Disk images and bind mounts do not qualify.

On systrap and ptrace, [synchronous transfers](src/file_stop.blood) can finish while the issuing thread is stopped at syscall entry. This includes eligible reads, writes, vectors, `lseek`, `sendfile`, `copy_file_range`, `splice` and `tee`. The supervisor checks the thread and arguments, copies or transfers data once and commits the result to the stopped registers. It leaves the original syscall intact when the caller must block or handle a signal. Socket routing checks both operands of `splice` and `sendfile` before selecting file service.

A [forked worker](tests/file_children.py) can use the same disposable root for a stopped transfer after fork or exec. Blood follows the creator generations registered by the tracer back to a live launch task. It uses the worker’s own pidfd to obtain the open file description.

For [ready eventfd and timerfd counters](tests/file_counters.py), Blood validates the eight-byte output on a stopped read or readv, pins the descriptor for one operation and requests a single nonblocking read in the file worker. This keeps the shared blocking flag unchanged. Empty counters, short buffers and unsupported operations retain caller semantics. The worker never retries a completed read after a transport error. The counter itself still lives in Linux.

[Timerfd updates](tests/timerfd_changes.py) exchange the requested deadline and the previous setting while the caller is stopped. This preserves the previous interval across a signal restart, including through a high duplicate. Absolute monotonic and boottime deadlines use the caller’s clock offsets. On `notify`, Linux [converts absolute times in the caller’s namespace](https://github.com/torvalds/linux/blob/v6.12/fs/timerfd.c#L200-L236) during the original swap.

[Watch updates](tests/file_watch_signals.py) use a synchronous register stop for traced launches. Replaying an `epoll_ctl` or inotify change after a signal could report a duplicate watch or a missing key. On `notify` those changes run in the caller and contribute to `vfs_watch_caller_total`.

A child exit can cancel a notification after a worker has moved a byte. Retrying a read can lose that byte, and retrying a write or `tee` can duplicate it. The [child exit tests](tests/application_delivery.py) cover both directions and both pipe copy operations. When a pipe read, write or pipe-to-pipe copy arrives by notification, Blood leaves the transfer to the calling thread. This can happen on the notify backend, in the virtual range or with all-slot dispatch. The counter `vfs_pipe_caller_total` records those decisions.

[Timer interrupt tests](tests/file_interrupts.py) check relative seeks, byte and vector I/O, file copies and appends on private files. Changing a shared offset, copying between files or writing a file requires a synchronous stop for Blood to complete the operation. This applies even to a positioned write because another caller can change `O_APPEND`. On paths using interruptible notifications, the original task performs those transfers after virtual device and socket dispatch. Fixed-offset reads and `SEEK_CUR` queries with zero delta can still use the supervisor. `vfs_seeks_total` counts successful seeks at register stops. `vfs_position_caller_total` counts decisions to leave these operations with the caller.

For [anonymous pipe reads](tests/file_pipe_reads.py), the file worker uses one [nonblocking read](https://github.com/torvalds/linux/blob/v6.12/fs/pipe.c#L308-L333) into a local buffer on requests that already reach Blood. The supervisor checks each destination before consuming any data. One operation preserves packet boundaries, including the discarded suffix of a truncated packet. A would-block result leaves the wait in the original task. The worker and supervisor both release their pipe references before the guest resumes. `vfs_pipe_reads_total` counts completed reads, including EOF.

For [anonymous pipe writes](tests/file_pipe_writes.py) of up to [PIPE_BUF](https://man7.org/linux/man-pages/man7/pipe.7.html), Blood gathers the payload once and asks the file worker to write it in one nonblocking operation. This path requires shared memory charging. A full pipe or a missing reader leaves the wait or signal to the calling thread. The tests cover packet mode, aliased writers, failed snapshots, a reader freeing space and `SIGPIPE`. The counter `vfs_pipe_writes_total` counts completions.

The [pipe tests](tests/file_pipes.py) check shared positions, packet boundaries, EOF and caller signals. The confined worker uses [nonblocking splice and tee](https://github.com/torvalds/linux/blob/v6.12/fs/splice.c) on verified pipe pairs or between a pipe and a private memory file. [FIFO tests](tests/file_fifo.py) exercise named and unlinked endpoints on private tmpfs, including mixed pairs, short reads and broken-pipe signals. [File splice tests](tests/file_splice.py) cover explicit offsets, short transfers, seals, file limits and faults after a copy completes. The `vfs_pipe_transfers_total` counter includes EOF. The `vfs_file_splices_total` counter measures the subset with a file endpoint.

[Byte count tests](tests/file_available.py) cover ordinary files, sparse files, memory files and read-only volumes. For `FIONREAD`, Blood uses [Linux’s signed 32-bit result](https://github.com/torvalds/linux/blob/v6.12/fs/ioctl.c#L811-L816) from the file size minus the shared position. Seeking beyond EOF can produce a negative count. A pipe still reports its queued byte count.

For current-offset reads and multi-range mapping checks, [address-space membership](src/application_spaces.blood) follows the actual [clone flags](https://man7.org/linux/man-pages/man2/clone.2.html). An ordinary fork can share a file position while keeping separate memory. A process created with `CLONE_VM` shares memory even outside a thread group. An [exec stop](https://man7.org/linux/man-pages/man2/ptrace.2.html) starts a fresh address space. Restored tasks initially count as sharing until they exit or exec. [The tests](tests/file_spaces.py) check process, thread and exec listeners separately.

[Scalar reads and writes](tests/file_scalar.py) on ordinary descriptors use the same file service as vectors. For standalone applications the filter selects requests from one byte through 1 MiB. The Docker filter selects up to 64 KiB for reads and 8 KiB for writes. Current-offset reads need a traced task with exclusive use of its address space and a verified destination. Writes require a shared memory charging domain. Each transfer still checks the description, filesystem, identity and operation limits. The supervisor releases temporary pins before resuming a pipe or socket call. The `vfs_scalar_files_total` counter counts completed scalar file transfers outside standard I/O. These also contribute to `vfs_sequential_total`.

For [read-only mounts](tests/file_readonly.py), regular files on tmpfs use the in-memory read path. On ext4 and XFS, the [file worker](src/file_cached_read.blood) tries a single [nonblocking read](https://man7.org/linux/man-pages/man2/preadv2.2.html) from the caller’s open description. A cache miss or unsupported operation can leave the read with the caller only after an explicit reply confirming no progress. A short read is final. The counters `vfs_readonly_reads_total` and `vfs_cached_reads_total` distinguish all completed local read-only requests from the subset served using `RWF_NOWAIT`.

For the supervisor’s direct children, [private reads](src/aio_files.blood) can use one buffer for a bounded read and the following copy into guest memory. The copy ends at the number of bytes read, including for overlapping buffers and short reads at EOF. A positive partial copy is final. If the copy cannot start, the checked page path uses the same bytes. [Tests](tests/file_position.py) cover both cases.

For small [positioned transfers](src/file_position.blood) on private memory files, Blood accepts the sync and priority hints for buffered I/O. On an `O_APPEND` description, [Linux pwrite](https://man7.org/linux/man-pages/man2/pwrite.2.html) appends while leaving the shared position unchanged. A sequential write advances that position. The worker uses one write on the original description for both cases. For [per-call append overrides](tests/file_append.py), Blood copies the bytes once from guest memory and submits a single [pwritev2](https://man7.org/linux/man-pages/man2/pwritev2.2.html) against the verified file. The shared append flag is unchanged. On [disposable roots](tests/file_upper.py) and eligible Docker memory files, the confined worker can make the same call with up to 8 KiB. The worker accepts a single local buffer on its pinned file and exactly one of `RWF_APPEND` and `RWF_NOAPPEND`, with optional sync and priority hints. The [position tests](tests/file_position.py) also cover aliasing and size limits.

[Caller metadata](src/proc_self.blood) handles the caller’s exact `/proc/self` and `/proc/thread-self` names on ordinary standalone mounts. Their numeric process and task paths qualify only when the innermost IDs expand to the original spelling. Numeric directories keep their directory type even on a no-follow lookup. Blood uses the caller’s namespace IDs for the link text. It can answer stat, lstat and statx for those links, selected process records, and individual file descriptors on the same proc mount. The [tests](tests/proc_self.py) compare a worker’s view before and after it unshares its file table, including an unlinked file, descriptor reuse and an exec in a fresh PID namespace. Process file contents still follow their own dispatch.

A [relative process lookup](tests/proc_self_at.py) can start at an explicit directory handle for the proc mount, the caller’s process or task directory, or its descriptor directories. Blood pins that directory, verifies the same object under the guest root and accepts only an exact record name. Replacing the handle with a regular directory takes effect on the next request.

For [process links](tests/proc_self_names.py), Blood checks that the proposed name of a regular file, directory or symlink resolves to the same object under the guest root. This covers `/proc/self` and `/proc/thread-self` links to cwd, root, exe and individual descriptors. It copies raw bytes up to the requested size without a terminator. [Anonymous pipes and sockets](https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html) use the pinned inode number. Event counters, epoll handles, timer and signal descriptors and inotify use a fixed list of recognized labels. Deleted names and unverifiable paths stay in the caller. The `vfs_self_names_total` counter records completed lookups.

[Filesystem statistics](src/file_statfs.blood) report the mount’s capacity, flags, filesystem type and block sizes. Blood leaves the backing filesystem ID and reserved words zero. The [tests](tests/file_statfs.py) compare relative paths, deleted files, `O_PATH` handles and proc aliases to the same open files. Standalone filesystem proxies support the same statistics queries through their mounted tree. A nonleader using `/proc/self` must share the relevant descriptor table, filesystem context or address space with the leader before Blood uses that thread’s handle. Other lookups, including unrecognized magic links, can still run in the caller and report native fields.

[File cache hints](src/application_file_io.blood) check the open file’s type and access mode for `readahead` and `posix_fadvise`. A valid request succeeds without prefetching or evicting host pages. The checks cover volumes, proxy filesystems, pipes and guest FUSE handles. Data transfers and durability requests still have separate handling.

An [exclusive create](tests/file_open_signals.py) can complete in the file worker before the new descriptor reaches the guest. Blood uses the original thread’s register stop for the change and a single listener reply for descriptor placement. It never repeats a committed create to recover a missed reply. The same path covers truncating opens through `open`, `openat`, `openat2` and `creat`. The notification platform keeps these changes in the calling task.

On systrap and ptrace, [attribute and size changes](tests/file_attribute_signals.py) can complete while the calling thread is stopped. This covers mode, owner, timestamps, truncation and bounded allocation. A signal arriving after a hole punch cannot make the worker punch the same bytes twice. The worker still checks the charge domain and file limits. Operations that can deliver a file size signal return to the caller. The notification platform leaves changes in the issuing thread.

For [advisory lock changes](tests/file_lock_signals.py) on private files, systrap and ptrace try one nonblocking operation while the thread is stopped. This includes blocking `flock` and `F_OFD_SETLKW` calls through duplicates. A separate open can still conflict. Only a confirmed conflict on a blocking request sends the task to sleep in Linux. Process-owned changes and notification-only changes stay in the application.

For [record locks](tests/file_watch.py), a process can see a lock on its own open description when it asks `F_GETLK`. An `F_OFD_GETLK` query on that same description ignores the lock. The [Linux query](https://github.com/torvalds/linux/blob/v6.12/fs/locks.c#L2144-L2181) changes only the lock type on an uncontested range. Blood retains the supplied offsets, length, PID and padding in that case.

A [regular file send](tests/file_send.py) can use the same file worker as `copy_file_range` for up to 1 MiB between distinct files on one private memory filesystem. File writes must share the caller’s memory charging domain. An anonymous pipe or private tmpfs FIFO can receive up to 64 KiB through the nonblocking splice service. Both operations work with high-numbered aliases and descriptors received over a Unix socket, including on notify. Blood preserves the source position for explicit offsets and checks the guest destination for the updated offset, including at EOF. Socket transfers keep their existing transport policy.

For ordinary guests, [`mincore`](src/file_mapping.blood) reports all mapped pages as resident, as in gVisor. This includes untouched pages and `PROT_NONE` mappings. [The residency probe](tests/file_residency.py) checks that a gap returns `ENOMEM` before the first output byte is written. Applications cannot use the vector to estimate the host’s file cache.

### File I/O queues

For [signalfd readiness](src/aio_signal.blood), one-shot AIO and io_uring polls can report `POLLIN` immediately when the issuing thread already has a matching blocked signal pending. Blood checks the guest’s queues without consuming the signal. A sole issuer can observe a shared signal. With multiple threads, systrap and ptrace require the signal to be pending on the issuer itself both before and after reading the pinned selector. The shared signal table must show either an untouched disposition or a verified persistent action installed before creating the workers. A subsequent setter attempt revokes that proof, even when the update fails. A sibling can consume a shared signal or change its disposition. [Tests](tests/application_delivery.py) cover independent thread queues, fork, aliases and realtime signal order.

A caller can ask to block additional signals during an [immediate poll](tests/application_delivery.py). Blood checks the submitting thread’s current mask. For `io_pgetevents`, the caller must already have enough completions or the deadline must have passed. An extended `io_uring_enter` poll can also return a partial batch or `ETIME` on an expired deadline. Neither path installs a mask or queues a waiter. Blocking waits still require a null mask or one that matches the thread. Unblocking a signal could deliver it during the wait and is unsupported.

The [native AIO implementation](src/aio.blood) supports `io_setup`, `io_submit`, `io_getevents`, `io_pgetevents` with [signal mask checks](src/aio_signal.blood), `io_cancel` and `io_destroy`. [Poll requests](src/aio_poll.blood) can wait on a pipe, private tmpfs FIFO, eventfd, timerfd, private Unix socket or private TCP or UDP socket and can be cancelled before completion. A separate [io_uring implementation](src/uring.blood) is available with the global `--iouring` flag. Add `--platform=ptrace` for [per-thread registered ring indices](src/uring_indices.blood) and [single-issuer queues](tests/ring_issuer.py). An application can close the original descriptor and continue using the registered ring with `io_uring_enter` and `io_uring_register`. It supports [custom queue sizes, extended entry layouts and restricted rings](src/uring_setup.blood), [linked file operations and skipped completions](src/uring_links.blood), [linked timeouts](src/uring_link_timeout.blood), operation probes, [sparse fixed-file tables, allocation ranges and tagged updates](src/uring_files.blood), [fixed-file installation and removal](src/uring_file_slots.blood), [messages and file transfers between guest rings](src/uring_message.blood), [descriptor-based metadata queries](src/uring_statx.blood), [guest attribute reads and writes](src/uring_attrs.blood), [file truncation](src/uring_truncate.blood), [range synchronization, allocation, hole punching and access hints](src/uring_ranges.blood), [registered buffers, table cloning and fixed transfers](src/uring_buffers.blood), [buffer groups](src/uring_provided.blood), [user-managed buffer rings](src/uring_buffer_ring.blood), [private TCP sends, receives and scatter/gather I/O](src/uring_tcp.blood), [private UDP sends and receives including POLL_FIRST](src/uring_datagram.blood), [nonblocking TCP and UDP multishot RECV and RECVMSG](src/uring_recv_multishot.blood), [UDP send and receive bundles](src/uring_udp_bundle.blood), [error queue reads](tests/ring_udp_errors.py), [SEND_ZC and SENDMSG_ZC with the copy fallback](src/uring_send_zc.blood), [TCP and UDP shutdown on private sockets](src/uring_shutdown.blood), [per-message UDP destinations](src/uring_udp_destination.blood), [waiting for stream data including MSG_WAITALL or a datagram with an optional linked timeout](src/uring_udp_wait.blood), [timed completion waits, multishot polls, poll updates, absolute and periodic timers](src/uring_wait.blood) and [synchronous and asynchronous cancellation by user data, file or opcode](src/uring_cancel.blood). Both interfaces can [watch the same sockets](tests/socket_polls.py) and signal an [eventfd](https://man7.org/linux/man-pages/man2/eventfd.2.html) after publishing results. Both handle bounded reads, writes, vectored transfers and synchronization on private tmpfs files and memfds. Blood completes the file operations during submission and queues the results. A thread can wait while other threads submit. There are no background disk requests. Neither interface invokes host AIO or host io_uring. The [detailed limits](COMPATIBILITY.md#file-io-queues) cover supported operations, memory accounting, queue sizes and flags.

[Single reads](src/uring_endpoint.blood) with `READ`, `READV` or `READ_FIXED` work on byte-stream pipes, private tmpfs FIFOs and private TCP and UDP sockets. To wait for data, submit one read with GETEVENTS and request one completion. A linked timeout can cancel the read. In a batch, an empty pipe or socket returns EAGAIN. The [pipe](tests/ring_pipe.py) and [socket](tests/ring_read_sockets.py) examples also run directly on Linux.

[Multishot reads](src/uring_read_multishot.blood) can return multiple completions from one submission on a byte-stream pipe, private FIFO or private TCP or UDP socket. They use provided buffers and progress while the creator’s thread group is inside `io_uring_enter`. See the [file I/O queue limits](COMPATIBILITY.md#file-io-queues). Run `python3 tests/ring_read_multishot.py` for the Linux comparison or pass `--iouring` to the guest runtime.

### Guest filesystem restrictions

The runtime always applies its own [Landlock policy](src/confinement.blood). Add `--landlock=enabled` before the command to let the guest [stack additional filesystem restrictions](src/guest_landlock.blood). This exposes Landlock ABI 3 to the application. The explicit `--landlock=3`, `4`, `5` and `6` settings select the corresponding [Linux Landlock ABI](https://docs.kernel.org/6.12/userspace-api/landlock.html). ABI 4 adds TCP bind and connect rules, ABI 5 adds device ioctl restrictions and ABI 6 adds scopes for signals and abstract Unix sockets. Launch fails if the host lacks the requested ABI. After a restriction request, the guest opens its own files in Linux. The runtime disables file injection and synthetic procfs responses for the associated syscall listener, including descendants, even if the request fails. An independent `exec` job receives its own listener and the original container policy. Guest Landlock and io_uring are both off by default. Use `./runb --landlock=enabled --iouring help syscalls` to inspect the filter with both enabled.

### Proc directory listings

Use `./runb --proc-listings do ls /proc` to enumerate the [synthetic root entries](src/proc_root.blood) alongside the guest’s own processes. The default listing contains the PID-only root. Application `getdents` and `getdents64` requests reach the supervisor in either mode. For [ordinary directories](tests/file_dirents.py), Blood validates a private output buffer and reads up to 64 KiB through the pinned description in a single register stop. It converts complete records for the older ABI. The [interruption test](tests/file_dir_signals.py) alternates descriptors while a timer fires. A notification can be cancelled after a directory cursor advances, so ordinary reads on notification-only routes run in the task. The counter `vfs_directory_reads_total` records completed batches including EOF. The three compatibility directories `bus`, `fs` and `irq` are empty. Directory inode numbers are hints and can differ from `stat`.

`--override-procs=kallsyms,version` adds an empty read-only `/proc/kallsyms` and replaces the synthetic version string with an empty file. A nonempty list enables root listings. Each of up to 64 distinct names must match `[a-z_-][a-z0-9_-]{0,254}`. Directory names, task names and links are reserved. OCI masks take precedence. See the [upstream proc inventory](https://github.com/google/gvisor/blob/master/pkg/sentry/fsimpl/proc/tasks.go#L81-L110). When the supervisor’s soft open-file limit is below 256, the overrides share one sealed empty inode. Each open still has an independent offset.

`--gvisor-marker-file` adds the [compatibility marker](https://github.com/google/gvisor/blob/master/pkg/sentry/fsimpl/proc/checkpoint.go#L37-L42) at `/proc/gvisor/kernel_is_gvisor`. Software that uses it for detection will identify this runtime as gVisor. Enable it only when that behavior is intended. The [supervisor memory snapshot](src/proc_memory.blood) at `/proc/sentry-meminfo` reports anonymous resident memory for `Alloc` and `HeapAlloc`, virtual data size for `HeapSys` and virtual size for `Sys`. These are estimates. Unavailable Go allocator and garbage collection counters read zero.

### Guest checkpoint interface

Open [`/proc/gvisor/checkpoint`](src/checkpoint_notice.blood) for reading before the next process checkpoint. A blocking read waits for a result. A nonblocking read returns `EAGAIN` while waiting. Each open delivers one line followed by EOF. Duplicate descriptors share the same bytes.

| Result | Reader |
| --- | --- |
| `resume\n` | Original process when `--leave-running` succeeds |
| `restore\n` | Process restored from the image |
| `error\n` | Original process if the supervisor fails during capture |

Reopen for the next checkpoint. The [gVisor interface](https://github.com/google/gvisor/blob/master/pkg/sentry/fsimpl/proc/checkpoint.go) uses a special proc file. Here the directory index reports a regular file, while `stat` and the open descriptor report a read-only FIFO with mode `0444`. A poll or epoll event can report both data and hangup. Drain the result before closing. Seeking, positioned reads and triggering a save by writing are unsupported. Each supervisor allows up to 64 pending opens or one eighth of its soft descriptor limit, whichever is smaller. Opening another reader releases slots with no readers left.

[`/proc/gvisor/spec_environ`](src/proc_environment.blood) reports the container’s OCI `process.env` in order, including duplicates and a NUL after every entry. Only the configured user can open this sealed snapshot. An `exec --env` override changes that job’s environment while the file continues to report the container specification. After restore, a new open sees the new bundle. An already open descriptor retains its old contents. OCI masks apply to both files.

## Networking

The [policy compiler](src/filter.blood) checks socket family, type, flags and protocol in classic BPF. On a private loopback network Blood creates TCP, UDP and datagram ICMP endpoints after applying the socket policy and any OCI restrictions. Tasks create Unix sockets under their own credentials. With a host socket factory, TCP and UDP creation still needs a worker. Unix and ping sockets stay in the guest. Virtual netlink, tracing, coverage, metric capture and standalone detached or created tasks retain supervision where needed. The [live dispatch test](tests/integration.py) checks notification counts for descriptor I/O, self-targeted process controls and private sockets. The socket request metric counts notifications only. Enable `--strace` at launch for late socket tracing on a foreground task. Raw IP and packet sockets remain disabled.

For a live Unix socket peer, Blood [reads the connection credentials](src/socket_credentials.blood) and translates the peer PID into the caller’s PID namespace using a pinned process handle. `SO_PEERCRED` keeps the UID and GID from connection time, even if the peer [changes identity](tests/docker_credentials.c). Linux answers on the original calling thread if the peer has exited or its IDs cannot be mapped. In a private application, [SO_PEERGROUPS](src/peer_groups.blood) returns the supplementary groups held at connection time. It requires a live mapped peer, and reports the required size without a partial list on `ERANGE`. Virtual network endpoints return `ENODATA`. The `peer_credential_queries_total` metric counts queries served by Blood.

The runtime adds [metadata protection](SECURITY.md#network-destinations) inside each new private network namespace. Docker bridge routes and TUN traffic use the same kernel check. Host-mode sockets are an explicit exception.

The [procfs inventory](src/proc_inventory.blood) includes a synthetic boot command line, empty module list, device and filesystem lists, cgroup controllers, AIO reservations and selected kernel limits. `/proc/mounts` snapshots the container init’s mount table, up to 1 MiB. [Link queries](src/proc_alias.blood) on `/proc/mounts` and `/proc/net` report `self/mounts` and `self/net`. Listing `/proc/net` uses the launch task’s private procfs. A relative open on that directory can read the [virtual socket tables](src/proc_sockets.blood).

[Read-only directory listings](src/proc_listing.blood) support `sysctl -a` and recursive walks of `/proc/sys`. The supervisor builds a name index on the first directory request. It includes `/proc/sysvipc` for both standalone containers and shared pods and `/proc/pressure` when the cgroup supplies pressure counters. The [IPC tables](src/shm_proc.blood) show a sibling container’s queues, semaphore sets and segments but replace process IDs outside the reader’s PID namespace with zero. Each open has an independent directory position. Relative reads still produce current values, including a fresh UUID on each open.

In a rootless loopback-only test bundle, recursive enumeration found all 84 names from runsc release-20261222.0 and 40 additional names. Available entries depend on the network, host kernel and OCI masks. The [memory and queue defaults](src/proc_inventory.blood) are compatibility values and make no guarantee about the host’s memory policy. The `tcp_fastopen_key` file is [always empty](https://github.com/google/gvisor/blob/master/pkg/sentry/fsimpl/proc/tasks_sys.go#L294). The two congestion-control lists report the algorithms the guest can select in its network mode.

`/proc/sys/fs/file-nr` estimates the guest file count from [the size of each process’s `fd` directory](https://github.com/gregkh/linux/blob/v6.12.113/fs/proc/fd.c#L269-L290). The estimate includes duplicate descriptors and can count a shared table more than once. It is unavailable above 4,096 processes. The last field uses [runsc’s file ceiling](https://github.com/google/gvisor/blob/master/pkg/sentry/fsimpl/proc/tasks_sys.go) and matches `/proc/sys/fs/file-max`. The guest can also read [numeric filesystem limits](https://docs.kernel.org/6.12/admin-guide/sysctl/fs.html) for `nr_open`, `mount-max` and `pipe-max-size`, the [kernel](https://docs.kernel.org/6.12/admin-guide/sysctl/kernel.html) PID wrap and overflow IDs and `vm/max_map_count`. With a dedicated cgroup v2 leaf, `/proc/pressure/{cpu,memory,io}` reports that leaf’s available [pressure data](https://docs.kernel.org/6.12/accounting/psi.html) as read-only snapshots.

The [network settings](src/sysfs.blood) include [IPv4](https://github.com/gregkh/linux/blob/v6.12.113/net/ipv4/sysctl_net_ipv4.c) and [IPv6](https://github.com/gregkh/linux/blob/v6.12.113/net/ipv6/sysctl_net_ipv6.c) values from the private namespace. The per-interface `conf` directories provide up to 40 more [read-only settings](src/route_netconf.blood) for `all`, `default`, `lo` and the optional `eth0`. These files cover the ephemeral port range, TCP buffers, retry and probe settings, IPv6 socket defaults, forwarding state and fragment timeouts. Only [selected settings](#private-sysctls) can be set at launch.

In `/proc/sys/net/core`, the guest can read [socket buffer limits](https://github.com/gregkh/linux/blob/v6.12.113/net/core/sysctl_net_core.c#L648-L711) for `optmem_max`, `rmem_default`, `rmem_max`, `wmem_default` and `wmem_max`. Linux exposes the receive and send buffer ceilings and defaults read-only in the private network namespace. These values can be shared across namespaces.

The [socket tables](src/proc_sockets.blood) at `/proc/net/{tcp,tcp6,udp,udp6,icmp,icmp6,raw,raw6,unix}` expose snapshots of the private namespace, including when `--network=host` is selected. They clear kernel pointer fields and omit the Unix transport for virtual netlink sockets. `/proc/net/netlink` lists bound virtual ports, groups, receive queue charges and guest inode numbers. `ss -lnt`, `ss -lnu` and `ss -lnx` can list guest listeners through their procfs fallback. Without `--netlink-diag`, `ss` may warn that `NETLINK_SOCK_DIAG` is unavailable. Each table must fit below 1 MiB and parse as complete UTF-8 rows. The socket tables, `netlink`, `packet`, `protocols`, `ptype` and `psched` also work through `/proc/self/net`, `/proc/thread-self/net` and `/proc/1/net`. Relative opens can use the calling process or thread’s corresponding numeric directory, including `task/TID/net`. Unrelated PIDs, other table names and unrecognized path spellings use the Linux per-process view.

Additional [network snapshots](src/sysfs.blood) include [TCP and IP counters](https://github.com/gregkh/linux/blob/v6.12.113/net/ipv4/proc.c#L457-L511) in `/proc/net/netstat`, interface IPv6 counters in `dev_snmp6/lo` and `dev_snmp6/eth0` when present, ARP entries, `dev_mcast`, `anycast6` and multicast memberships in `igmp` and `igmp6`. Each snapshot must fit below 1 MiB. As in [runsc](https://github.com/google/gvisor/blob/master/pkg/sentry/fsimpl/proc/task_net.go), `packet`, `protocols` and `ptype` contain headers only and `psched` reports fixed timing constants.

In `--network=none`, [UDP multicast](src/multicast.blood) supports [IPv4 joins and leaves](https://github.com/gregkh/linux/blob/v6.12.113/net/ipv4/ip_sockglue.c#L1162-L1188) and [IPv6 joins and leaves](https://github.com/gregkh/linux/blob/v6.12.113/net/ipv6/ipv6_sockglue.c#L828-L847). Select loopback explicitly with `127.0.0.1` in `ip_mreq` or interface index 1 in `ip_mreqn` or `ipv6_mreq`. IPv4 requires an IPv4 UDP socket. IPv6 requires an IPv6 UDP socket. The [protocol-independent interface](https://www.rfc-editor.org/rfc/rfc3678.html#section-5.1) also accepts `MCAST_JOIN_GROUP` and `MCAST_LEAVE_GROUP` with interface 1 and a matching address family. The two APIs share membership state. Other network modes deny these options. Automatic joins and source-specific joins are unsupported.

The [UDP socket controls](src/multicast_options.blood) cover multicast loopback, delivery from all joined groups, IPv4 TTL, IPv6 hop count and the outgoing interface. The [IPv4 selector](https://github.com/gregkh/linux/blob/v6.12.113/net/ipv4/ip_sockglue.c#L1099-L1160) accepts `in_addr`, `ip_mreq` or `ip_mreqn`. Use `127.0.0.1` to select loopback with a source address, or index 1 to select just the interface. The [IPv6 selector](https://github.com/gregkh/linux/blob/v6.12.113/net/ipv6/ipv6_sockglue.c#L473-L499) takes index 1. An all-zero selector resets the outgoing interface for either family.

On a Docker bridge the guest opens and accepts sockets in its own cgroup. Docker’s private Linux network handles routing, DNS, published ports and the transport. On the first mediated operation, Blood registers the [socket description](src/docker_endpoints.blood) under its Linux socket cookie. Aliases share the description. Reusing a descriptor number for another socket changes its identity. A [receive queue query](src/socket_unread.blood) reports unread stream bytes or the size of the first UDP datagram. The `bvisor_bridge_unread_total` counter includes only successfully delivered Docker bridge results. Blood answers `SO_DOMAIN`, `SO_TYPE` and `SO_PROTOCOL` from this bounded table. See `bvisor_bridge_endpoints_total`, `bvisor_bridge_queries_total` and `bvisor_bridge_connects_total` in `export-metrics`.

On a default bridge, [Blood workers](src/docker_addresses.blood) handle TCP and UDP bind, connect, listen, shutdown and [common socket options](src/docker_ip_controls.blood) under the caller’s credentials. Up to 32 TCP connects can wait independently. A separate [sender](src/docker_datagrams.blood) handles named UDP `sendto` and simple UDP and connected TCP `sendmsg` and `sendmmsg` calls up to 65,535 payload bytes. For plain messages the supervisor gathers up to 1,024 segments with one bounded read. A short copy sends no packet. For longer connected TCP messages the sender transmits a prefix and reports the actual byte count. A short send ends the batch before the next header. Ancillary data remains on the bounded completion path. [Blood receives](src/endpoint_receive.blood) named packets, message vectors and explicit requests for truncation or the error queue. Plain connected `send` and `recv` calls on ordinary low descriptors keep the Linux fast path. The [bridge test](tests/docker_network.c) checks descriptor reuse, connection errors, identity changes, short writes, batches, empty datagrams, vector I/O, truncation, timeouts and half-close behavior.

[IPv4 and IPv6 message calls](src/route_io.blood) accept 1,024 iovecs per message. This includes every entry in `sendmmsg` and `recvmmsg`. The dispatcher processes at most 64 messages per call. Each sender sees a copied payload and any permitted metadata. For a blocked receive the saved vector table describes only the current entry. [Unix sends](src/unix_payload.blood) also accept 1,024 iovecs. The completion worker can send up to 256 KiB at once on a connected Unix socket and the mapped Docker sender up to 65,535 bytes. The socket send buffer can impose a smaller limit. A short stream write stops a batch before the next entry. A datagram or sequenced packet must fit in one message. Netlink operations retain a 64-vector limit.

The traced Docker bridge also completes [named UDP reads](src/endpoint_receive.blood) before resuming a stopped caller. The synchronous path checks both halves of the address pointer, pins the socket in the original namespace and honors short source buffers, peeking, truncation and empty packets. The `bvisor_bridge_udp_recvfrom_total` counter counts successful calls, including peeks. An empty blocking read uses the existing interruptible listener path. Connected reads without a source address keep their previous routing.

On eligible Docker networks, [named UDP sends](src/socket_send_stop.blood) use a synchronous register stop on ordinary descriptors and high aliases. Blood validates the full destination and payload before submitting them to the identity-bound sender. The `bvisor_bridge_udp_sendto_total` counter tracks those completions. Connected scalar sends without a destination retain their existing dispatch.

A [stopped Docker IP sender](src/docker_message_stop.blood) can complete UDP `sendmsg` and nonblocking TCP `sendmsg` on the traced backend. The call must already qualify for a stopped `sendmsg` under the OCI profile. The sender uses the same per-task identity check and message parser on ordinary and high descriptors, including inherited `O_NONBLOCK` and explicit `MSG_DONTWAIT`. The `bvisor_bridge_tcp_sendmsg_total` and `bvisor_bridge_udp_sendmsg_total` counters count completed calls. A blocking TCP message keeps the existing wait queue.

The [Docker IP transfer path](src/docker_vectors.blood) handles eligible TCP and UDP `read` and `readv` calls up to 64 KiB and TCP and UDP `write` and `writev` calls up to 65,535 bytes. A blocking call must be ready on the pinned description. An empty queue, backpressure or a competing reader can leave the wait with the caller. The sender can leave a blocking call with the guest after an explicit `EAGAIN` without progress. A confirmed TCP `EPIPE` also returns control to the original write for native `SIGPIPE` delivery. A short success or a missing acknowledgement never retries the payload. For ordinary descriptors numbered 3 and above, the filter covers 1–1,024 segments, positive scalar reads under traced backends and positive scalar writes on workloads configured with the Docker IP sender. Zero-length calls keep their Linux behavior, including empty UDP packets. A receive must fit writable private anonymous mappings before Blood consumes the first byte. Unverified output ranges stay in the caller. A ready TCP write uses the same [identity-bound sender](src/docker_datagrams.blood) as a stream message. The `bvisor_bridge_tcp_writes_total` and `bvisor_bridge_tcp_vectors_total` counters count scalar and vectored TCP completions. The `bvisor_bridge_scalar_reads_total` and `bvisor_bridge_scalar_writes_total` counters track scalar completions. The matching `vector` counters track vectored operations.

Ordinary scalar and vector socket transfers use [synchronous stops](src/file_stop.blood) on traced backends. This prevents a signal from cancelling a completed transfer and causing the caller to repeat it. On all-slot listeners, the notification backend and slots reserved for virtual descriptors, Linux executes plain byte operations on the connected stream or Docker socket. The IP layer still handles private UDP queues, addressed operations, message headers and explicit TCP truncation and error-queue reads. TCP byte counters cover traffic mediated by Blood and can omit direct transfers.

On loopback-only interfaces, `--network=none` workloads can use [Blood TCP](src/loop_stream.blood). Blood handles binding, port conflicts, connection setup, backlogs, [accept](src/loop_accept.blood), shutdown, endpoint options and diagnostics. A private byte-stream socket pair carries each connection. Only a connected endpoint receives its peer’s data. A half-close updates the states reported by `TCP_INFO`, procfs and [socket diagnostics](src/loop_diagnostics.blood). Linux supplies buffering and readiness, with no external TCP socket. Accepted connections can use ordinary descriptor numbers, including redirection onto standard input or output. On connected streams, including low aliases, `MSG_TRUNC` skips bytes without copying them to the caller and `MSG_ERRQUEUE` leaves ordinary data queued. For `FIONREAD`, a new socket reports zero and a listener returns `EINVAL` even with pending connections. The [TCP transfer path](src/socket_vectors.blood) handles eligible `read`, `write`, `readv` and `writev` calls up to 64 KiB on ordinary aliases, including accepted connections. It uses the same output checks as Docker. A single writable destination in the initial process can receive a prefix from a private buffer with copies split at page boundaries. Blocking reads with a raised receive threshold stay in the caller. Writes use one private snapshot and report the actual byte count. A full queue or broken pipe leaves blocking and `SIGPIPE` delivery in the calling thread. The `bvisor_tcp_scalar_reads_total` and `bvisor_tcp_vector_reads_total` counters and matching `writes` counters track completions through this path. A short stream write stops a `sendmmsg` batch at that entry. Guest Landlock ABI 4 and later keep TCP sockets in the guest for port rule enforcement. This path supports up to 256 tracked endpoints. Standalone `create` and detached runs also use this path. Shared networks, io_uring and engine-managed bridges keep their existing transport.

On a private TCP connection, [the segment size](src/loop_segments.blood) follows both `TCP_MAXSEG` offers and the negotiated timestamp space. A listener change applies to future handshakes. A connected socket keeps its current segment size. `TCP_INFO` reports the local advertised size, the effective send size and the initial window and timeout values. Per-direction segment counts describe writes observed by Blood, split at the negotiated size. They exclude bytes transferred directly by Linux. The private queue moves each write without constructing IP packets. Restoring a connected pair starts a fresh handshake and accounts for the restored queue.

[TCP message reads](src/stream_lowat.blood) honor `SO_RCVLOWAT` up to the smaller of the requested size and 64 KiB. A short prefix stays in the queue until enough bytes arrive, the receive timeout expires or the peer closes. This includes copied TCP messages and scalar `recv(MSG_PEEK)` up to 64 KiB on both private and Docker bridge connections, including low-numbered aliases. Larger scalar peeks use the carrier’s byte queue. If the requested size is smaller than the carrier’s polling threshold, Blood rechecks the queue every 10 ms without changing the shared socket option. Nonblocking reads can take the available bytes immediately. `MSG_PEEK | MSG_WAITALL` waits for one bounded prefix without consuming it.

[Readiness checks](src/stream_wait.blood) account for TCP receive thresholds on timed and untimed poll, select and level-triggered epoll sets of up to 64 virtual IP sockets. The same checks handle hangup on idle TCP sockets and pending datagram errors. A connected UDP socket or one requesting extended errors can wake a mixed wait with `POLLERR` before any data arrives. Reading `SO_ERROR` leaves undrained `MSG_ERRQUEUE` records visible. A sole traced init on private loopback can use the Linux readiness marker between sends. Blood still checks pending errors first. A clone, exec job, relay or parked receive requires monitoring for new errors. A short receive queue still permits write readiness on that stream. A private edge monitor wakes the supervisor when more data arrives. Up to 64 waits and 256 interests can be pending. The same checks apply to unmasked `ppoll`, `pselect6`, `epoll_pwait` and `epoll_pwait2`, including low-numbered aliases. Descriptor sets for select can reach 1,024 slots. A set can include [anonymous pipes](src/pipe_wait.blood), [event counters, timers and Unix sockets](src/event_wait.blood) alongside virtual sockets. Each sample checks pipe inode and direction. Counters, timers and local sockets must match the original private watch using `KCMP_EPOLL_TFD`. Polling a local socket leaves queued data and rights untouched. Temporary references are released before sleeping, so the monitor cannot delay EOF or a broken pipe. With at most eight private endpoints and no pending work, the supervisor can [reuse the poll arguments](src/idle_markers.blood) for unchanged last-close watchers. Every poll resolves the slots again. Other mixed descriptor types, signal masks and edge-triggered or one-shot epoll watches use Linux readiness. They can report bytes below `SO_RCVLOWAT`, miss an initial TCP hangup or report a queued datagram error as readability.

With `--network=sandbox`, Blood can also [connect streams](src/stream_link.blood) through the [outbound TCP relay](src/stream_relay.blood). The relay opens the external socket and forwards bytes in both directions. With up to eight streams on a channel it can forward four full 64 KiB blocks in one turn. A short write stops the transfer until the remaining bytes drain. Blood handles the guest socket and connection status. This path requires the default FIFO queue, delayed acknowledgements and software segmentation. Traffic shaping, packet capture, shared network setups, io_uring and guest Landlock port restrictions use the existing packet transport.

On systrap and ptrace, [scalar sends](src/socket_send_stop.blood) can complete while the caller is stopped. Blood enqueues a UDP packet or sends up to 64 KiB on a connected TCP stream. For a TCP send without a destination, a larger write, backpressure before any progress or a broken stream leaves the original call with Linux for blocking and `SIGPIPE` delivery. This path covers the virtual descriptor range and all slots in compatibility mode. The notification backend, optional netlink services, system mode and guest Landlock keep their existing dispatch. [Signal tests](tests/socket_send_stop.py) check each packet and byte across repeated timer interrupts.

The [TCP message sender](src/stream_send.blood) can complete a high-numbered private `sendmsg` with one checked prefix in the stopped caller. Blood tries the write even if `POLLOUT` is clear, because a small write can still fit. A blocking request which returns `EAGAIN` without a prefix uses the existing queue. Once the peer accepts a prefix, its length remains attached to the matching syscall until the exit stop so an interrupt cannot replay it. The [send tests](tests/socket_send_stop.py) exercise both a conservative readiness threshold and a full buffer.

The [high descriptor filter](src/high_socket_filter.blood) covers slots 512–1023 on traced private IP networks with file tracking. For each operation the OCI profile must permit the full original interface and `sendto`. Compatibility mode, guest Landlock, optional netlink services, io_uring and system mode retain their existing dispatch. The [stopped handler](src/high_socket_stop.blood) pins the thread and open description and checks the endpoint cookie. It can service eligible TCP reads and writes, including vectored transfers. A plain `recv` or unnamed `recvfrom` up to 64 KiB can use the same checked scalar read. This includes `MSG_DONTWAIT`. Ready `recvmsg`, named `recvfrom`, peeks and untimed single-message `recvmmsg` can complete at that stop through the [message parser](src/endpoint_receive.blood). The parser checks the same address and control fields as a parked receive. Wait-all and multi-message batches retain their separate paths. Blood also handles datagram `write`, `writev`, `sendmsg`, `read`, `readv`, `recvfrom`, `recvmsg` and `recvmmsg` inside that stop. [Tests](tests/high_sockets.py) exercise connected streams, duplicates, pipes and Unix sockets in the same range.

For [virtual datagram reads](src/udp_receipt.blood), Blood borrows queued packets while copying payloads and controls. When it can finish a read while the task is stopped, it commits the queue change and sets the return register before the task can handle another signal. [Signal tests](tests/udp_receipts.py) exercise every receive interface on this path and verify 6,400 ordered libc reads under a timer. A receive that must wait uses a [listener redirect](src/syscall_redirect.blood). On notification paths Blood removes packets and releases the queue charge only after Linux accepts the reply. A rejected reply leaves packets and socket errors available for a retry. When a blocking `recvmmsg` waits between entries, Blood [reserves its completed packets](src/udp_prefix.blood) until the call returns. A timeout returns the completed count. Interruption can return `EINTR` with the destination buffers already written and the packets restored in order. A reader can get a short batch if a second reader owns a reservation or the receive budget cannot accommodate another maximum-size packet.

For a [redirected blocking receive](src/udp_commits.blood), Blood tracks one pending reply per stopped thread. It records only the committed result, listener, notification ID and syscall identity. If a signal interrupts the same marker as Linux accepts a reply, Blood can return the committed value at the syscall exit stop before Linux builds the signal frame. An unaccepted reply leaves the normal interruption or restart in place. The [blocking tests](tests/udp_receipts.py) cover every receive interface with and without restartable handlers. A [checkpoint](src/socket_checkpoint.blood) can interrupt an empty redirected receive, validate the restartable marker and recover the original syscall for both live continuation and restore. A partial receive or a completed marker needs a retry.

On notification paths without this exit stop, Linux can accept a reply while the issuing thread is already leaving its [interruptible wait](https://github.com/torvalds/linux/blob/v6.12/kernel/seccomp.c#L1075-L1106). That thread can receive `EINTR` after Blood has consumed a packet. The [receipt tests](tests/udp_receipts.py) cover rejected replies and queue order. To stress the remaining race, run these commands from the repository root. The first exercises scalar and vectored reads under a 1 ms timer. The second calls libc directly to report a sequence gap before Python can retry it. The race depends on scheduling and can take several runs to observe.

```sh
./runb --platform=notify --network=sandbox do python3 -ISB - --stress < tests/udp_receipts.py
./runb --platform=notify --network=sandbox do python3 -ISB - --raw < tests/udp_receipts.py
```

On Blood TCP and UDP sockets, [`IP_BIND_ADDRESS_NO_PORT`](tests/deferred_port.py) lets a client bind an IPv4 or IPv6 source address with port zero. Blood chooses an ephemeral port when the client connects or sends its first datagram. A passive TCP socket gets its port on `listen`. The allocator keeps its existing conflict rules, so it can use a different port per destination. On UDP disconnect, Blood releases a port allocated by `connect`, `sendto` or `bind` with port zero. A requested nonzero port stays reserved. The original source address survives independently, including a wildcard hidden by a connected peer. These [IPv4](https://github.com/torvalds/linux/blob/v6.12/net/ipv4/af_inet.c) and [IPv6](https://github.com/torvalds/linux/blob/v6.12/net/ipv6/af_inet6.c) bind choices survive private replay. A socket can also narrow its automatic range with `IP_LOCAL_PORT_RANGE`. Blood still skips reserved ports and applies the namespace bounds. [Private TCP and UDP checkpoints](src/saved_ip_bindings.blood) preserve the range, the option for future binds and the address held by an earlier deferred bind. This includes a loopback address with no port yet. The restore target must support the same Blood transport.

The [UDP service](src/udp_endpoint.blood) also handles isolated loopback traffic. Blood assigns local ports, matches IPv4 and IPv6 destinations, and builds datagram and control records. The virtual transport and Docker bridge can [copy a destination and its payload](src/ip_gather.blood) in one read when they fit together in 64 KiB and use no ancillary data. The [receiver](src/udp_receive.blood) supports blocking waits and vectored reads. On loopback and the sandbox’s own interface, [per-message controls](src/udp_ancillary.blood) select a local source, hop limit and traffic class without changing socket defaults. An IPv4 packet on a dual-stack socket can report both IPv4 controls and IPv6 packet information with a mapped address. Outbound IPv6 supports a single packet information record selecting the sandbox source and interface. A private [readiness socket](src/udp_marker.blood) signals arrivals and shutdown. `ss` and `/proc/net/udp` include the virtual endpoints. Each of up to 256 endpoints can queue 264 KiB including a 768-byte charge per packet, subject to `SO_RCVBUF`. Isolated standalone `create` and detached runs also use this service. The sandbox network can also use the [UDP relay](src/udp_relay.blood). The confined transport opens the upstream socket and routes replies by port, address and endpoint cookie. Shared networks and io_uring retain Linux UDP. Docker bridge traffic keeps its engine-configured network.

A group of TCP listeners or unicast UDP sockets sharing a port with `SO_REUSEPORT` can [split traffic](src/reuse_port.blood) across members. Connected UDP and exact local addresses take precedence. A flow keeps its destination while the same sockets are eligible. Closing an unrelated descriptor leaves that selection intact.

[UDP corking](src/udp_cork.blood) combines writes across aliases when the sender uses `MSG_MORE` or `UDP_CORK`. The first write supplies the destination and packet options. Clear `UDP_CORK` to send the data. When only `MSG_MORE` is active, a send without that flag completes the packet. A peer change while data is pending returns `EBUSY`. Overflow, closing the last alias and write shutdown discard unfinished output. A [private loopback checkpoint](src/saved_udp_output.blood) can preserve a pending datagram with its original segmentation and packet options when the image holds a unique destination. `R181` stores the unfinished bytes after the receive queue. Restore waits for the application to flush them, even for a zero-length packet.

[Batched UDP](src/udp_batch.blood) copies the headers and vector tables of up to 32 messages with one payload vector each. Loopback sends to a connected peer or a shared explicit destination gather at most 65,507 payload bytes into one private copy. They select the matching unicast receiver once and account for every packet separately. A receive can take this path when all packets are queued or a nonblocking call or `MSG_WAITFORONE` can return a queued prefix. A timeout pointer keeps the per-entry path. Message lengths, payload writes and queue accounting still follow message order. A receive can copy each source address into its own buffer and return the full length even if the buffer is short. Partial tables, overlapping metadata, mixed destinations, send controls and receive control buffers over 4 KiB use the ordinary per-entry path.

A [single receive](src/udp_output.blood) or [batch](src/udp_scatter.blood) on a direct child can copy payloads, source addresses, controls and result fields in one permission-checked `process_vm_writev`. Both paths build the same timestamp, packet information, hop limit, traffic class, overflow and segmentation records. The 64 KiB limit includes all metadata. Padding stays untouched. A short copy completes only the messages whose length fields were written, consumes the faulting packet, and preserves the rest of the queue. A later `EFAULT` following a successful prefix is visible through `SO_ERROR`.

[Software UDP segmentation](src/udp_segments.blood) supports `UDP_SEGMENT` on a virtual socket or a single `sendmsg` call. Each dispatch can send up to 128 datagrams. A longer batch returns the count of complete messages. `UDP_GRO` on a local unicast receiver can combine segments from the same send and report their size in a control message. The relay receives individual datagrams. Private loopback checkpoints retain the segment size on queued records even when the receiver has since disabled coalescing.

[Virtual UDP receive metadata](tests/datagram_fields.py) includes `SO_TIMESTAMP`, `SO_TIMESTAMPNS`, their explicit `SO_TIMESTAMP_NEW` and `SO_TIMESTAMPNS_NEW` time64 variants, and `SO_RXQ_OVFL`. `SO_TIMESTAMPING` and `SO_TIMESTAMPING_NEW` support software receive timestamps, including the optional receive filter. The first of three clock records is the packet time. The two hardware records are zero. Transmit and hardware timestamps are unsupported. Time64 receive records use the selected control type and a pair of 64-bit values for seconds and the requested fractional precision. Blood records realtime and the cumulative drop count when it queues a packet with the corresponding option enabled. A peek returns the same values.

[Private TCP](src/stream_arrival.blood) snapshots the listener’s software timestamp settings at the handshake. Accepted sockets keep those settings even after the listener changes. Both `recvmsg` and `recvmmsg` return the selected microsecond or nanosecond timestamp, then any requested software clock record and the `TCP_INQ` hint. [Receive tests](tests/tcp_arrival.py) cover the old and time64 selectors on both IP families. A peek and a consuming read of the same queued bytes share a timestamp. Blood records the most recent observed send to the queue, including a send before accept. It uses first observation for bytes received through an unobserved native write or a relay. Multiple sends may share a timestamp. The byte queue does not preserve individual packet boundaries.

The [private UDP checkpoint](src/saved_udp_arrivals.blood) stores the socket settings, accumulated losses and original per-packet metadata in `R180` images. Restore rebuilds these queues in Blood without sending the saved payloads through a temporary Linux socket. These images require private socket replay. For private loopback refusals, `R182` preserves the one-shot `SO_ERROR` value separately from the FIFO of extended errors. Reading one before a checkpoint leaves the other available after restore.

The [datagram ICMP service](src/echo_socket.blood) shares the UDP readiness and queue limits. It checks the caller’s effective and supplementary groups against `ping_group_range` and allocates echo identifiers separately from UDP ports. It answers IPv4 and IPv6 echo requests for local addresses and the active sandbox gateway. It never sends ICMP beyond the sandbox. The [echo tests](tests/echo_sockets.py) check checksums, duplicate identifiers, descriptor aliases, gateway pause and the separate `/proc/net/icmp` and `/proc/net/icmp6` tables. Checkpointing an open virtual ICMP socket is unsupported.

An ordinary private `--network=sandbox` launch uses a [socket relay](src/socket_transport.blood). The guest network namespace contains only loopback. Blood presents [a point-to-point `eth0`](src/socket_interface.blood) in procfs, sysfs, the interface name and index ioctls and optional route queries. The interface has index 2 and MTU 65535. The supervisor passes datagrams and connected byte queues to the worker. This path never creates a TUN device or parses guest IP packets. The [interface test](tests/outer_policy.py) denies TUN setup outside the sandbox while exercising both protocols.

The [packet relay](src/transport.blood) still requires `/dev/net/tun` for shared sandboxes, system containers, CNI, OCI prestart or createRuntime hooks, io_uring and sandbox images requiring Linux TCP or UDP. Eligible standalone sandbox restores use the socket relay. It also handles configurations that require Linux TCP, such as guest Landlock ABI 4 and later, disabled delayed acknowledgements or disabled software segmentation.

Each eligible [sandbox link](src/udp_link.blood) can use one to eight queues, including with `--netgofer=proxy`. A socket’s cookie selects one transport worker for the lifetime of its open description. The queues share the existing 256-flow limit. Packet captures, checksum offloads, traffic shaping, external packet proxies and `--netgofer=proxy-loopback` use the packet transport.

In `--network=none`, TCP and UDP sockets support [path MTU discovery](src/inet_control.blood) modes 0 through 5 with `IP_MTU_DISCOVER` or `IPV6_MTU_DISCOVER`. Both `--network=none` and `--network=sandbox` can query the connected path with [IP_MTU](https://man7.org/linux/man-pages/man2/IP_MTU.2const.html) or `IPV6_MTU`. [SO_BROADCAST](https://man7.org/linux/man-pages/man7/socket.7.html) is available on UDP in `--network=none`. Explicit io_uring destinations remain restricted to unicast. `statefile --get udp_path_options` counts saved UDP sockets with broadcast enabled or a nondefault discovery mode. `statefile --get tcp_path_options` counts TCP sockets with a nondefault mode. Only the control for the socket’s own address family is available. The path MTU is queried from the new route after restore.

In `--network=none`, the [TCP controls](src/inet_control.blood) include [TCP_LINGER2](https://man7.org/linux/man-pages/man7/tcp.7.html) for the orphaned FIN_WAIT2 timeout and `TCP_DEFER_ACCEPT` for delaying accept readiness until data arrives. On [virtual streams](src/deferred_stream.blood), including `--network=sandbox` with the socket relay, `TCP_DEFER_ACCEPT` delays readiness until the first payload, FIN or deadline moves the connection into the accept queue. Both queues share the listener backlog and endpoint limit. A handshake still waiting for its first byte cannot be saved. Linux [rounds the requested delay](https://github.com/gregkh/linux/blob/v6.12.113/net/ipv4/tcp.c#L3608-L3621) to retransmission intervals. `SO_LINGER` separately controls the effect of closing the last descriptor.

On a Blood stream, `TCP_LINGER2`, `TCP_WINDOW_CLAMP` and `TCP_CONGESTION` store and report normalized endpoint settings. They do not implement a FIN_WAIT2 timer, change flow control or select a congestion algorithm on the relay’s upstream Linux socket. The relay accepts the names `reno` and `cubic`. Linux transport modes retain their existing option restrictions.

Use `--netlink-uevent` to enable [device monitors](src/netlink_uevent.blood) without a host subscription. Groups 1 and 2 represent kernel and userspace devices. As in [gVisor](https://github.com/google/gvisor/blob/master/pkg/sentry/socket/netlink/uevent/protocol.go), there is no hotplug event source. Explicit acknowledgment requests can produce a local reply. On all virtual netlink sockets, `recvmsg` supports [packet information and credentials](src/route_io.blood). `NETLINK_PKTINFO` reports group zero for unicast replies. `SO_PASSCRED` adds synthetic kernel credentials. `NETLINK_BROADCAST_ERROR` and `NETLINK_NO_ENOBUFS` can be set and queried, though the virtual network produces no broadcasts or asynchronous overflow reports.

Add `--netlink-diag` for read-only [socket diagnostics](https://man7.org/linux/man-pages/man7/sock_diag.7.html). For example, `./runb --netlink-diag --netlink-route do ss -lnt 'sport = :8080'` selects TCP listeners. The [supervisor](src/socket_diagnostics.blood) returns IPv4 and IPv6 TCP and UDP records, plus Unix socket names, peers, queue sizes, shutdown state and mapped owner IDs. `ss -lnitm`, `ss -lnum` and `ss -lnxm` show socket memory usage. TCP reports [connection statistics](https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/tcp.h#L219-L291) and congestion control information. A Unix listener can report up to 64 pending clients when each client is visible in the table. Results describe the private network namespace even in host mode. The [filter](src/diagnostic_filter.blood) supports state masks, ports, interface indices and up to 64 forward conditions on ports, interfaces and address prefixes. A [single-record lookup](src/single_diagnostic.blood) takes an inode for Unix sockets or an address and port tuple for IPv4 or IPv6, with both cookie words set to `0xffffffff`. [TCP](https://github.com/torvalds/linux/blob/v6.12/net/ipv4/inet_diag.c#L486-L519) uses the local endpoint as the source. [UDP](https://github.com/torvalds/linux/blob/v6.12/net/ipv4/udp_diag.c#L34-L48) uses it as the destination. Ambiguous matches fail. One lookup or dump per send, up to 8 KiB of input including 2 KiB of filter instructions, with a single reply packet of up to 16 KiB. Larger results return an error. No socket destruction, private cookies or multicast. Each netlink flag works independently and adds supervisor work on ordinary socket operations.

`ss -an -f netlink` shows [bound virtual netlink endpoints](src/netlink_diagnostic.blood) when `--netlink-diag` is enabled. Each socket appears once, even if it has multiple descriptors or groups. Dumps include the protocol and port ID and can request memberships, flags, buffer limits and receive queue charges. `connect` to the virtual kernel sets the connected state and `AF_UNSPEC` clears it. Restore preserves this state. Queued records still refer to the original guest inode numbers.

Add `--netlink-route` before the command for [read-only interface and route queries](src/route_messages.blood). For example, `./runb --netlink-route --network=sandbox do ip -j addr` shows the private loopback and TUN addresses. This also supports `socket.if_nameindex()`, glibc interface enumeration and Node’s `os.networkInterfaces()`. Host networking still reports the private interfaces. The flag costs extra supervisor round trips on regular socket traffic, so the default is off.

On a Docker bridge, [blocking connected TCP messages](src/docker_stream_wait.blood) up to 65,535 bytes can wait for send capacity when the caller supplies no ancillary data or destination. A batch that waits for its first entry returns after that entry. Applications can send the remaining entries in another call.

With [Blood TCP](src/stream_send.blood), a blocking `sendmsg` or the first entry in `sendmmsg` can wait for the send queue to drain. The wait honors `SO_SNDTIMEO`, `O_NONBLOCK` and `MSG_DONTWAIT`. A batch stops after a short write or a blocked subsequent message. A full wait table returns `EAGAIN`. Checkpoint rejects a pending send.

For a connected Unix socket, [Blood can send in the original task](src/unix_caller.blood) when up to 1,024 buffers describe one contiguous byte range with no address. Threads sharing a tracked table within one process qualify for sends without controls. On a private table, a single [credential record](https://man7.org/linux/man-pages/man7/unix.7.html) matching the caller’s process ID, real UID and real GID can use the same path. The receiver must enable `SO_PASSCRED` before the send to see those credentials. Sending from the original task preserves the sender PID seen by `SO_PASSCRED`, `SIGPIPE` on a broken stream and blocking waits for room on datagrams. It requires a traced backend and an OCI profile that allows both `sendmsg` and `sendto` without argument restrictions. The last member of a [tracked shared table](tests/unix_tables.c) can use this path once its peers have exited, executed a new program or unshared the table. The [sender tests](tests/unix_caller.py) cover signal interruption, automatic restart and plain sends by a thread sharing the table.

Disjoint, overlapping and reversed ranges also preserve the sender PID when the stopped caller has exclusive use of its address space and a private vector and the OCI profile permits `pwritev2` without restrictions. The [socket write](https://github.com/torvalds/linux/blob/v6.12/net/socket.c#L1082-L1097) uses the original vector with offset −1. For nonblocking sends Blood selects `RWF_NOWAIT`. A request to suppress `SIGPIPE` can take this path only if the caller already ignores the signal and leaves it unblocked. A shared vector, concurrent thread or outstanding asynchronous I/O selects the copied-message path.

The same checks cover a [single-entry Unix batch](tests/unix_single_batch.py) when the OCI profile also permits `sendmmsg` unconditionally. Blood writes the number of bytes to `msg_len` after a successful send and returns one message. A failed store returns `EFAULT` after the send, following [Linux ordering](https://github.com/torvalds/linux/blob/v6.12/net/socket.c#L2589-L2609). The original header never reaches the host socket API.

Other `sendmsg` calls and larger or unsupported `sendmmsg` batches use [bounded snapshots and pinned descriptors](SECURITY.md#socket-message-transfers). For a non-root Docker sender, a [credential-bound worker](src/docker_unix_messages.blood) supports connected Unix streams, datagrams and sequenced packets without control records. `SO_PASSCRED` on worker-sent messages reports the caller’s UID and GID with PID zero. Plain `send` and `sendto` preserve the sender PID. A connected [Unix stream or sequenced-packet write](src/unix_stream_wait.blood) can wait for room, honoring `SO_SNDTIMEO`, `O_NONBLOCK` and `MSG_DONTWAIT`. The completion worker also supports [blocked transfers](tests/unix_rights.py) of regular files, pipes, FIFOs and `/dev/null`. The retry uses the pinned descriptions even if another thread reuses the descriptor numbers. If the first entry of a batch blocks, the retry reports one completed entry. A copied message can return `EPIPE` without delivering `SIGPIPE`. Plain connected TCP `send` and `write` can deliver the signal in the calling task. Applications that rely on passing arbitrary Unix sockets, explicit Unix destinations, credentials or blocking sends should check the compatibility limits there.

A copied `sendmsg` on an [unnamed Unix datagram pair](tests/unix_datagram_wait.py) can also wait for space on a fresh standalone private network. This works on all three backends for a payload without ancillary data. The first `connect` that leaves the private IP stack cancels pending datagram retries with `EAGAIN` and disables new ones for that workload. This preserves the original destination even if the caller reconnects through a duplicate. Sends from the original task continue to use Linux blocking semantics.

The [Unix socket comparison](tests/compare_unix.py) checks stream, datagram and sequenced-packet behavior against Linux. Supply `--runsc PATH` to use gVisor instead. The script reports differing values for each case.

All three virtual netlink protocols support [batched I/O](src/route_batch.blood) through [sendmmsg](https://man7.org/linux/man-pages/man2/sendmmsg.2.html) and [recvmmsg](https://man7.org/linux/man-pages/man2/recvmmsg.2.html). One call processes up to 64 datagrams. Each has its own address, scatter/gather buffers and result length. Receives also report credentials, packet information and truncation when requested. As on [Linux](https://github.com/gregkh/linux/blob/v6.12.113/net/socket.c#L2783-L2798), `MSG_WAITFORONE` switches to nonblocking reads after the first datagram, and the relative timeout is checked after each successful receive. Set `SO_RCVTIMEO` to bound the wait for an individual packet. Enabling virtual netlink requires [pidfd_getfd](https://man7.org/linux/man-pages/man2/pidfd_getfd.2.html) during launch.

The [route socket](src/route_socket.blood) accepts up to 16 [rtnetlink](https://man7.org/linux/man-pages/man7/rtnetlink.7.html) requests per send, totalling at most 8 KiB across 64 buffers. It validates the batch framing before returning a single packet of up to 16 KiB with the original sequence numbers. It supports link, address and route dumps, individual links and the fixed IPv4 and IPv6 unicast rules. Use `ip -j netconf` to see forwarding, reverse path filtering and proxy settings for each [interface and protocol](src/route_netconf.blood). Use `ip -d link show type tun` for the sandbox interface and `ip link show nomaster` for both standalone interfaces. [Link filters](src/link_filter.blood) recognize TUN and interface master selection. Unregistered device kinds leave the dump unfiltered. As on [Linux 6.12](https://github.com/gregkh/linux/blob/v6.12.113/net/core/rtnetlink.c#L1921), `RTEXT_FILTER_SKIP_STATS` leaves the standard link counters in the reply. Destination lookups select the longest matching prefix, optionally on a particular link. `ip route get fibmatch` returns the matching subnet, local address or default route. The private point-to-point link and loopback have no virtual neighbor cache. [Neighbor and forwarding table queries](src/route_neighbor.blood) return empty dumps and report missing entries on individual lookups. `ip netns list-id` returns no assigned peers. [Namespace ID queries](src/route_nsid.blood) accept visible PIDs and descriptors for the guest network namespace. [Interface statistics](https://docs.kernel.org/6.12/networking/statistics.html) are available through `ip -s link` and `ip stats show group link`. The supervisor reads the private namespace’s `/proc/self/net/dev` for each sample. It reports aggregate drops, frame errors and carrier errors from that file. There are no separate driver or offload counters. Routes describe the private interface topology. The relay can still reject the destination. [Socket options](src/route_options.blood) include `NETLINK_CAP_ACK`, `NETLINK_EXT_ACK` and membership operations for link, address and route groups. [Error replies](https://www.kernel.org/doc/html/v6.12/userspace-api/netlink/intro.html#extended-ack) can include a diagnostic string. The fixed topology generates no change events. With [strict checking](src/route_strict.blood), dumps can filter addresses by interface and routes by table, output interface, protocol and route type. Unsupported strict selectors, malformed headers and unknown devices produce errors. Peer messaging, multicast sends and route changes are unsupported. [Checkpointing route sockets](src/saved_routes.blood) requires loopback-only networking.

Loopback and Unix sockets work with the default `--network=none`. For a running container in `none` or `sandbox` mode, [port forwarding](src/forward.blood) connects host clients to a guest loopback TCP service. Local clients need no authentication.

* `./runb port-forward demo 8080:80` listens on host 127.0.0.1 port 8080 and connects to 127.0.0.1 port 80 inside `demo`. With a single port, both ends use that port.
* `./runb port-forward --ipv6 demo 0:80` uses ::1 at both ends. A local port of zero requests an available port and prints the selected number on standard output.
* `./runb port-forward --stream /tmp/service.sock demo 80` connects to an existing Unix stream listener for a single exchange. Add `--ipv6` to reach a guest service on ::1.

With [userspace TCP](src/loop_forward.blood), the supervisor looks up the exact guest loopback family and port. It connects a private stream directly to the matching listener’s accept queue. A missing listener refuses the connection. Guest and control-client sockets are separate, with a bounded byte copy in each direction. The supervisor admits up to 128 forwarded connections per network, subject to endpoint capacity. When init exits, the supervisor allows up to one second to drain pending replies before closing the guest network.

The [forwarder](src/forward.blood) limits outstanding socket requests to eight so that a burst of clients leaves room for other controller requests. A single [poll loop](https://man7.org/linux/man-pages/man2/poll.2.html) handles up to 128 active connections, with independent 64 KiB buffers in each direction. Guest [connection setup](https://man7.org/linux/man-pages/man2/connect.2.html) has a 15-second deadline. The listener watches a [pidfd](https://man7.org/linux/man-pages/man2/pidfd_open.2.html) for container init. On exit it stops accepting clients and allows up to two seconds to drain existing transfers.

* In `--network=sandbox`, guest addresses on `eth0` are 192.0.2.2 and, when IPv6 is enabled, 2001:db8::2. A separate Blood process relays outgoing TCP and UDP through unprivileged connected sockets. It adds no host routes. The worker excludes private IPv4 ranges, link-local addresses, loopback and several reserved ranges. IPv6 egress is restricted to a subset of global unicast. For [CRI pods](#cri-pods), the daemon can explicitly grant private nameserver access. Treat these filters as experimental.
* `--host-loopback` maps 192.0.2.1 and 2001:db8::1 to host 127.0.0.1 and ::1 in sandbox mode. This grants access to host services. Blood answers gateway echo requests locally even without this flag.
* `--netgofer=proxy` runs the [Blood TCP/UDP relay](src/network.blood) as a dedicated Landlock-restricted worker per queue. `--netgofer=proxy-loopback` additionally routes IPv4 addresses 127.0.0.2 through 127.255.255.254 to host loopback. This includes resolver addresses such as 127.0.0.11 and 127.0.0.53 and **grants access to other host services listening there**. The private `lo` retains 127.0.0.1/32 and ::1. Both modes require the sandbox owner and exclude CNI and an [external proxy](#sandbox-packet-proxy). The default `--netgofer=off` keeps the ordinary relay in sandbox mode.
* Use `--num-network-channels=4` for four transport channels. The default is one channel. `--network-processors-per-channel=N` assigns N workers to each channel. Zero selects one. Each [Blood relay process](src/network.blood) owns one queue. The product must be between one and eight. On the [multiqueue TUN path](https://docs.kernel.org/6.12/networking/tuntap.html#multiqueue-tuntap-interface) Linux distributes the flows. The 256-flow limit is divided among workers, so a busy queue can run out of slots even when others are idle. Only the sandbox owner configures queues. Members inherit the layout and report it through `--netlink-route`.
* On the packet path [the TCP worker](src/transport.blood) tracks cumulative acknowledgments, windows, retransmissions, peer MSS and half-closes. It limits each stream to 16 outstanding segments, or eight when the negotiated payload size exceeds 16 KiB. The worker holds at most 256 flows. The private link uses up to 32 KiB of payload per TCP segment, subject to the guest’s advertised maximum and available receive window. The worker negotiates [window scaling](https://www.rfc-editor.org/rfc/rfc7323.html#section-2.2), buffers up to 65,535 bytes per stalled upload and drains these bytes before forwarding a half-close. An empty [window probe](https://github.com/torvalds/linux/blob/v6.12/net/ipv4/tcp_output.c#L3999-L4025) can recover a lost update. A missing MSS option selects the [TCP defaults](https://www.rfc-editor.org/rfc/rfc9293.html#section-3.7.1). The independent upstream connection negotiates its own limits. The [packet builder](src/packet.blood) computes [Internet checksums](https://www.rfc-editor.org/rfc/rfc1071.html) with two 64-bit loads per 16-byte block. There is no inbound routing, recursive DNS service or general ICMP forwarding. Applications need a reachable resolver for DNS.
* `--tx-checksum-offload` allows [partial checksums](src/tun_checksum.blood) on guest transmissions over the private Linux TUN link. The relay verifies the declared field location and [pseudo-header sum](https://docs.kernel.org/6.12/networking/checksum-offloads.html) before using TCP data. It finishes UDP checksums for ICMP quotation. `--rx-checksum-offload` requests partial checksums for locally generated TCP and unfragmented UDP packets going to the guest. Each flag is optional. Packet logs always use complete checksums and exclude the TUN header.
* `--gso` enables Linux [TCP segmentation offload](https://docs.kernel.org/6.12/networking/segmentation-offloads.html) on guest transmissions. It also enables TX checksum offload and conflicts with `--tx-checksum-offload=false`. The relay consumes validated IPv4 or IPv6 TCP batches directly on the ordered byte stream. Traffic shaping and packet capture keep separate packets for accounting. The link does not require hardware offload on the host interface.
* With multiple queues, offload, GRO or packet capture enabled, `debug ID` on a stopped container includes `linkStats`. `linkQueues` in the container record gives the configured queue count. `linkStats.queuesUsed` counts the queues that opened an upstream flow. `txPartial` and `rxPartial` count partial-checksum frames sent and received by the guest. `txGSO` counts TCP segmentation batches delivered by Linux. `groMerged` counts additional packets joined to an existing batch. `linkStatsError` is nonzero if the relay could not return its final counts.
* `--gvisor-gro` enables [TCP receive aggregation](src/tcp_gro.blood) on the sandbox link. The relay keeps the first packet in its original TUN read buffer, appends eligible payloads in the spare space and records the last arrival time. It can combine consecutive payloads in one upstream write after validating each packet. A sequence gap, window change, timestamp change or a different flow ends the run. Buffered data is flushed before the next poll. Capture and rate accounting still use individual IP packets. `--software-gso` defaults to true and lets a single upstream read supply multiple TCP segments. Set it to false to limit each read to one negotiated segment.
* [The TCP receive queue](src/tcp_receive.blood) holds up to 32 disjoint ranges within the advertised window. Earlier bytes take precedence on overlap. A half-close waits for every preceding byte. With `--tcp-delayed-ack=enabled` (default), the worker can acknowledge two consecutive segments together and sends any pending acknowledgment before polling again. `--tcp-delayed-ack=disabled` acknowledges each data segment immediately, or each aggregate when GRO is enabled. It replies immediately to gaps, gap fills, PUSH, FIN and stalled writes.
* The relay negotiates [TCP timestamps](src/tcp_timestamp.blood) with a random clock offset per connection. It checks for [stale segments](https://www.rfc-editor.org/rfc/rfc7323.html#section-5) and adjusts the payload for [option space](https://www.rfc-editor.org/rfc/rfc6691.html). A delayed ACK echoes the first timestamp in that batch. [Selective acknowledgments](https://www.rfc-editor.org/rfc/rfc2018.html) report up to three ranges with timestamps or four without, most recently updated first. [Loss recovery](src/tcp_sack.blood) retransmits the unacknowledged part of the oldest segment after three duplicate acknowledgments or reports of three complete segments beyond the gap. Reports never release bytes. A cumulative acknowledgment releases them and a timeout clears the reports. The upstream socket has independent congestion control.
* The [retransmission timer](src/tcp_retransmit.blood) starts at one second. It smooths round-trip measurements and tracks their variation using [RFC 6298](https://www.rfc-editor.org/rfc/rfc6298.html#section-2) with [Linux’s 200 ms floor and 120 s ceiling](https://github.com/torvalds/linux/blob/v6.12/include/net/tcp.h#L134-L135). A timeout doubles the interval. Retransmitted data stays out of timing samples until the entire affected flight has been acknowledged. A partial acknowledgment restarts the timer. Duplicate acknowledgments alone leave it running. The worker waits until a descriptor becomes ready or the earliest retransmission, window probe, fragment expiry or idle timeout.
* [Reassembly for TCP, UDP and gateway echo packets](src/fragments.blood) accepts IPv4 with optional NOP and End-of-List padding. [IPv6 options](src/ip_options.blood) may include one Hop-by-Hop header before the optional [Fragment Header](https://www.rfc-editor.org/rfc/rfc8200.html#section-4.5) and one Destination Options header after it, up to 256 bytes each. Pad1, zero-filled PadN and skippable options are accepted. Routing headers and unsupported options that require discarding a packet are dropped silently. These parsing rules grant no additional guest socket privileges. The relay accepts at most 16 incomplete datagrams and 128 parts each, discards overlaps and expires partial datagrams after 60 seconds. It can carry 65,507 bytes of IPv4 UDP payload or 65,527 bytes over IPv6. An IPv6 first fragment must include the full transport header. The upstream network may impose a lower limit.
* [UDP errors](src/icmp.blood) for refused ports and unreachable hosts or networks generate [ICMPv4](https://www.rfc-editor.org/rfc/rfc792.html) or [ICMPv6](https://www.rfc-editor.org/rfc/rfc4443.html#section-3.1) replies on the guest link. The relay quotes just the IP and UDP headers of the most recent successful send on the flow. A delayed error can refer to an earlier datagram. The worker permits an initial burst of 16 errors and replenishes one credit every 100 ms. Guests can enable `IP_RECVERR` or [`IPV6_RECVERR`](https://github.com/gregkh/linux/blob/v6.12.113/net/ipv6/ipv6_sockglue.c#L445-L451) and receive these reports with `recvmsg(MSG_ERRQUEUE)`. This also supports the [glibc DNS resolver](https://github.com/bminor/glibc/blob/release/2.41/master/resolv/res_send.c#L771-L781) over IPv6.
* `--network=host` gives the guest TCP and UDP sockets created in the host network namespace. This allows access to host services and network interfaces. Unix sockets stay in the private namespace.

### Running with passt

Use `--network=sandbox --passt-binary=/usr/bin/passt` on the sandbox owner to send outbound IPv4 TCP and UDP through a trusted local [passt](https://manpages.debian.org/trixie/passt/passt.1.en.html) installation. This is optional. The default sandbox relay runs entirely in Blood. Run as a non-root user and supply an absolute path with no symlinks. The [launcher](src/passt.blood) checks for a dated release of at least 2024-07-26 and verifies that the gateway answers before starting the workload.

The guest keeps `192.0.2.2` on eth0 with MTU 65,520. The worker uses a private [Ethernet stream](src/passt_frames.blood), admits unfragmented packets to the public IPv4 destinations of the ordinary relay and excludes locally assigned addresses seen at startup. Gateway echo stays local. There is no IPv6 default route, host loopback alias, inbound port mapping, private DNS forwarder or general ICMP forwarding on this link. Use a single queue without CNI, `--netgofer`, `--network-proxy-path`, GSO or GRO.

The [packet worker](src/packet_link.blood) applies the same flow limits and pause controls as the packet proxy below. It completes missing IPv4 UDP checksums on replies from passt, then verifies the resulting packet before injection. Link loss stops the workload. As with other external software, trust the installation and all helpers it can load. See [the trust boundary](SECURITY.md#external-network-helpers).

Run `python3 -B tests/passt.py --runtime ./runb --passt /usr/bin/passt` to test two isolated network namespaces connected by a virtual Ethernet pair. The test requires `ip`, `unshare`, `setpriv` and TUN. It checks local TCP and UDP echo up to the link MTU, pause and resume, host-address exclusion, packet capture and helper shutdown. Use repeated `--flag=--option=value` arguments for additional runtime flags.

### Sandbox packet proxy

Use `--network=sandbox --network-proxy-path=/absolute/path/to/socket` on the sandbox owner to route guest traffic through an existing [Unix sequenced-packet listener](https://man7.org/linux/man-pages/man7/unix.7.html). Start the listener as the runtime user before launch. The socket and every path component must be free of symlinks. The [link worker](src/packet_link.blood) verifies the endpoint and its credentials. Closing the connection while a workload is running stops the workload.

Each record in either direction contains one IPv4 or IPv6 packet of up to 65,535 bytes, starting with the IP header. Ethernet and TUN metadata stay off the wire. Guest addresses remain `192.0.2.2` and `2001:db8::2`. The peer receives TCP and UDP traffic to the virtual gateways and the ordinary relay’s public unicast destinations. It decides how to forward those packets. Gateway echo stays local.

The [reply checks](src/proxy_packet.blood) require IP and transport lengths, addresses, checksums including IPv4 UDP, and a matching outbound flow. TCP requires a guest active open. The 256-entry table ages UDP entries after 60 seconds and TCP after five minutes without guest transmissions. Pause clears the table. IP options, extension headers, fragments and unsolicited inbound connections are unsupported. Use one queue without CNI, port mappings, host loopback, GSO or GRO. Capture, pause, byte shaping and checksum offload work on this path. The external peer always handles complete checksums.


### Pausing the sandbox network

Start the owner with `--network=sandbox --pause-external-networking` to keep guest loopback available while disabling its [external relay](src/external_link.blood). A bundle can also request this with the annotation `dev.gvisor.flag.pause-external-networking=true`. An annotation cannot undo the operator's pause. The setting applies to the entire sandbox. It requires the link owner and excludes CNI and published port mappings.

```sh
./runb --network=sandbox --pause-external-networking run -d -b "$bundle" demo
./runb debug --pause-external-networking=false demo
./runb debug --pause-external-networking=true demo
./runb debug demo
```

The last command shows `externalNetworkPaused` in the owner’s record. This runtime exposes the [lifecycle controls](https://github.com/google/gvisor/blob/master/pkg/sentry/control/lifecycle.go) through `debug`. Use `pause` and `resume` without `debug` to control the processes separately.

The interface stays configured. During pause the worker discards packets before capture, including gateway echo requests. It closes upstream connections and drops queued fragments and delayed packets. Existing streams can time out and applications may need to reconnect. Data already delivered to either kernel can still arrive. If the worker cannot drain the outgoing queue during resume, it stays paused and reports an error. Stop sending before retrying.

### Sandbox packet logs

Launch the owner with `--network=sandbox` and either or both of the [runsc packet log options](https://github.com/google/gvisor/blob/master/runsc/config/flags.go).

* `--log-packets` sends [header summaries](src/packet_summary.blood) to the selected debug log or stderr. Each line identifies direction relative to the guest, size and IP addresses. TCP and UDP headers supply ports, TCP supplies flags and ICMP supplies type and code. Fragments show their ID. No packet payload is printed. The usual `--debug-command`, `--debug-log-format` and `--alsologtostderr` settings apply.
* **`--pcap-log FILE` records payloads.** The [writer](src/packet_log.blood) creates a new file with mode 0600. It uses little-endian PCAP 2.4, microsecond timestamps and [LINKTYPE_RAW](https://www.iana.org/assignments/pcap/pcap.xhtml) for IP packets up to 65,535 bytes. Inspect it locally with `tcpdump -nn -r FILE`.

The capture covers packets on the owner’s private TUN link, including traffic from members. With only `--log-packets`, the worker queues a short header prefix with the original packet length. When PCAP is enabled it queues complete frames for both outputs. While the link is active, it records outbound packets before shaping, policy checks and reassembly. It records inbound packets after a successful write to the link, including individual fragments and retransmissions. Guest loopback, host sockets and the relay’s separate upstream connections are outside this view. Logs are best effort. A full writer queue drops records and shutdown allows up to one second for the writer to finish.

Once a detached container stops, `debug ID` reports `packetsLogged` for records confirmed by the writer and `packetsDropped` for timestamp or queue failures reported by the relay. The relay stops sending before reporting this count. `packetLogError` is zero on success, 5 on a missing acknowledgment or 110 on a timeout. A writer error takes precedence over a relay error. If either acknowledgment is missing, the corresponding count remains zero. A failed writer can leave unconfirmed records in its queue or file.

### Sandbox egress limits

Use the [token bucket](src/token_bucket.blood) on a private `--network=sandbox` link to bound traffic leaving the guest. For example, this command allows an initial burst of 128 KiB and replenishes one MiB per second.

```sh
./runb --network=sandbox --qdisc=tbf --qdisc-tbf-rate=1048576 \
    --qdisc-tbf-burst=131072 do /bin/true
```

As in [runsc](https://github.com/google/gvisor/blob/master/pkg/tcpip/link/qdisc/tbf/tbf.go), the rate is in bytes per second and the burst must fit a full packet. This link needs a burst of 65,535 to 4,294,967,295 bytes. The bucket starts full. The relay charges every outgoing IP packet before reassembly, including headers, retransmissions and individual fragments. IPv4, IPv6 and all sandbox members share one bucket. Select the limit on the network owner. Loopback inside the guest, inbound replies and separately mapped ports are outside the bucket.

At most one packet waits in each Blood worker. A [shared token bucket](src/shared_credit.blood) enforces one rate and one initial burst across every queue, including when OCI annotations set the limits. The remaining backlog uses the TUN queue and can experience loss. The worker continues to poll the control socket, remote traffic and timers. The default `--qdisc=fifo` processes at most eight packets between polls. `--qdisc=none` handles one per poll. Either mode leaves the kernel's TUN queue in place. Rate and burst settings require `tbf`.

The OCI annotations `dev.gvisor.flag.qdisc=tbf`, `dev.gvisor.flag.qdisc-tbf-rate` and `dev.gvisor.flag.qdisc-tbf-burst` can enable a limit or lower existing ceilings. The [annotation checks](https://github.com/google/gvisor/blob/master/runsc/config/flags.go#L280-L327) reject increases. An annotation cannot enable external networking.

## Resources and inspection

Normal launches require a unified cgroup v2 hierarchy with `cpu`, `memory` and `pids`. The runtime uses a writable delegation or asks the local systemd manager for a new scope. The [scope request](src/systemd.blood) carries forward visible hard limits on memory, swap, tasks and CPU bandwidth. It cannot reproduce shared accounting with other processes in the original service. Use an explicit delegation below the service for an aggregate service budget.

For cgroupfs use `--cgroup-root DIR` or set `BVISOR_SHIM_CGROUP_ROOT` in the containerd environment. Delegate a writable parent with the three controllers already enabled in `cgroup.subtree_control`. The runtime creates separate leaves for the guest and the supervisor with its workers. It leaves the parent's settings unchanged. Both leaves start with `memory.oom.group=1` and, where available, `memory.swap.max=0`. Explicit OCI swap and OOM settings apply to the guest. Missing controllers abort launch. The standalone `--ignore-cgroups` override disables this protection and is unsuitable for untrusted workloads. Docker has no such override.

For direct delegations, [cleanup](src/cgroup_cleanup.blood) requires user extended attributes on the state lock and cgroup directories. The launcher or deleting client checks each parent, leaf inode, device and random marker before removing an empty leaf. It retries a busy leaf for about a quarter second. The supervisor retains no directory handle to the delegated parent. Replacement, an incomplete registration or loss of the recovery record can require manual cleanup. Systemd collects transient scopes separately.

To restrict device opens in the guest cgroup as well as on the guest mounts, add `--device-cgroup=enforce`. The [device filter](src/device_guard.blood) requires kernel support and permission to load, attach and query a [cgroup v2 device program](https://docs.kernel.org/admin-guide/cgroup-v2.html#device). It allows only the standard character devices and private PTY classes selected by the OCI rules. The filter stays attached until the leaf is removed. A setup failure aborts launch. With `--device-cgroup=best-effort` a failure before attachment produces a warning and leaves the mount rules in force. A failed check after attachment aborts either mode. `--device-cgroup=skip` is the default for this runtime, including rootless use. Inspect `deviceCgroup` in `debug ID` to see whether the filter was installed.

[The privileged device test](tests/device_cgroup.py) runs inside a temporary, diskless QEMU VM using software emulation, a static BusyBox executable, `cpio` and a readable x86-64 kernel. Run `python3 -B tests/device_cgroup.py --runtime ./runb --busybox /path/to/busybox` with a trusted local build. The test includes a process outside the container’s mount namespace and another guest in a child cgroup. It checks directional opens through an alias and repeats the device checks after killing the supervisor.

With `--cgroup-root DIR`, an OCI bundle can use [`linux.cgroupsPath`](https://github.com/opencontainers/runtime-spec/blob/v1.2.1/config-linux.md#cgroups-path) to name a fresh direct child. For example, with parent `/sys/fs/cgroup/my-service`, the values `job-1` and `/my-service/job-1` both select `/sys/fs/cgroup/my-service/job-1`. Use a valid container ID as the leaf name. An existing group, a nested relative path, or any other parent fails. These paths require explicit delegation and conflict with `--ignore-cgroups`. The containerd shim handles its own generated group name [separately](#containerd-shim).

```sh
./runb update --memory 134217728 --pids-limit 32 demo
printf '%s\n' '{"cpu":{"quota":50000,"period":100000}}' | ./runb update --resources=- demo
./runb read-control demo memory.max
./runb write-control demo pids / pids.max 64
./runb usage demo
./runb usage --full demo
./runb usage --fd demo
./runb export-metrics demo
./runb --metric-server=127.0.0.1:9090 metric-server
```

[Default budgets](SECURITY.md#default-protections) apply before guest launch. Explicit OCI settings take precedence. Check `cpu.max`, `memory.max` and `pids.max` with `runb read-control demo NAME`. The runtime also checks the task count after moving an exec loader into the guest leaf, before running the requested command.

`--in-sandbox-cgroup=v2` selects a single read-only cgroup v2 view. When requested by an OCI mount at `/sys/fs/cgroup`, the view exposes only the container’s delegated leaf. [Mount preparation](src/mount_options.blood) treats `cgroup` as `cgroup2` and skips legacy controller submounts under that path. Without this flag, the same root mount works and controller submounts fail validation. `--mount-cgroup-v2` is a retired flag accepted without effect. Guest cgroup v1 and writable cgroup mounts are unsupported.

These examples assume a running `demo` under the default state root. Limits are in bytes, CPU times in microseconds. The OCI resource parser supports memory limits, reservation, combined memory plus swap, CPU period, quota, shares, burst, idle, CPU and NUMA sets, a PID limit and selected `linux.resources.unified` keys. CPU and NUMA sets require a delegated cpuset controller. An explicit `cgroup` or `cgroup2` mount at `/sys/fs/cgroup` exposes the container’s leaf read-only. The default quota view rounds fractional CPUs up with a two-CPU floor bounded by available CPUs. Disable it with `--cpu-num-from-quota=false`. See [the scheduling code](src/scheduling.blood) for per-process scheduling, I/O priority, OOM adjustment, [CPU affinity](#cpu-affinity) and optional time namespace offsets.

The optional [loader CPU policies](src/setup_cpu.blood) use the [runsc flag syntax](https://github.com/google/gvisor/blob/master/runsc/config/flags.go). Set `--sandbox-creation-cpu-policy=1500m` for a floor of 1.5 CPUs during setup, or `--sandbox-lifecycle-cpu-policy='max(4x,1000m)'` for the larger of four times the workload quota and one CPU during restore. `uncapped` removes the temporary leaf limit. Neither policy changes the parent. The default here is `1x` for both policies.

A policy applies only to a new standalone leaf with a finite OCI quota and no hooks. The runtime reads back [`cpu.max`](https://docs.kernel.org/admin-guide/cgroup-v2.html#cpu-interface-files) after each change and reinstates the original quota before publishing the created state or starting execution. Checkpoint capture and final cleanup run outside the workload leaf and keep its quota unchanged. Use `--boot-times-log` to see when the loader and application limits took effect.

The [unified controls](src/cgroup.blood) include `memory.swap.high`, `memory.oom.group` and `cpu.weight.nice` (−20 to 19). Use one of CPU shares, weight or nice in each request. Clear `cpu.idle` to set a weight on an idle group. A combined quota and burst update can lower or raise both together. It must keep the burst at or below a finite quota. Failed writes trigger an attempt to restore earlier values. Lowering a memory limit can reclaim pages or kill a task even if a later change fails. Read back the effective setting with `read-control`. The guest's `/proc/meminfo` and `sysinfo` use the limit [rounded to pages by Linux](https://github.com/gregkh/linux/blob/v6.12.113/mm/page_counter.c#L266).

Set [`memory.checkBeforeUpdate`](https://github.com/opencontainers/runtime-spec/blob/main/config-linux.md#configLinuxMemory) to `true` in `linux.resources` or an update document to check a new memory ceiling before writing any controls. The runtime compares the page-rounded limit with [`memory.current`](https://docs.kernel.org/6.12/admin-guide/cgroup-v2.html#memory-interface-files) and rejects a smaller limit. This covers `memory.limit`, unified `memory.max`, the CLI memory option, containerd Update and direct `write-control` on `memory.max`. A successful update retains this setting until changed or the supervisor exits. This check samples usage once. New allocations can still race the write. The v2 controller also accepts the explicit defaults `useHierarchy: true` and `disableOOMKiller: false`.

[Guest memory statistics](src/proc_memory.blood) report KiB in `/proc/meminfo`, pages and event counts in `/proc/vmstat`. With a delegated [memory controller](https://docs.kernel.org/6.12/admin-guide/cgroup-v2.html#memory-interface-files), they use the leaf’s `memory.current` and `memory.stat`. Otherwise the runtime adds up [resident memory](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html) and faults of live guest processes. This estimate counts shared pages once per process, treats resident pages as active and drops a process’s counts on exit. `MemAvailable` adds the file cache excluding shared memory to free memory, capped at the guest total.

[Block I/O limits](src/block_io.blood) require the delegated [v2 I/O controller](https://docs.kernel.org/admin-guide/cgroup-v2.html#io). Use `update --blkio-weight N` or [OCI blockIO](https://github.com/opencontainers/runtime-spec/blob/v1.2.1/config-linux.md#block-io) for a weight from 10 to 1000, per-device weights and read or write throttles in bytes or operations per second. The runtime maps these weights linearly to `io.weight` from 1 to 10000. The unified interface accepts `io.weight` and `io.max` in v2 units, including a per-device weight reset to `default` and rate resets to `max`. Each update accepts up to 256 fields. It checks current values before writing and attempts to roll back earlier writes on error. Updates across controllers are not atomic. The actual effect depends on the host storage stack. There is no CFQ leaf weight or BFQ-specific interface.

Pass `--app-huge-pages=false` to disable transparent huge pages for guest processes. The [guest launcher](src/guest.blood) sets [PR_SET_THP_DISABLE](https://man7.org/linux/man-pages/man2/PR_SET_THP_DISABLE.2const.html) before starting init or an exec job. Forked children and replacement programs inherit the restriction. The default `true` leaves the caller’s settings in place. Neither setting changes system-wide memory policy. This control is separate from HugeTLB allocation limits.

Checkpoint records the [THP disable flags](https://man7.org/linux/man-pages/man2/PR_GET_THP_DISABLE.2const.html) under `statefile --get=thp_disable`. The value is 0 for default, 1 for fully disabled or 3 for disabled except where explicitly advised. Restore keeps the stricter of the saved and current restrictions. It fails if the kernel cannot apply the selected restriction.

[OCI hugepageLimits](https://github.com/opencontainers/runtime-spec/blob/main/config-linux.md#configLinuxHugePageLimits) accepts `[{"pageSize":"2MB","limit":4194304}]` for a 4 MiB budget. The supported page sizes are `2MB` and `1GB`. The [HugeTLB implementation](src/hugetlb.blood) sets the [allocation and reservation limits](https://github.com/gregkh/linux/blob/v6.12.113/mm/hugetlb_cgroup.c#L667-L708) together when both files exist. To set them separately use unified keys such as `hugetlb.2MB.max` and `hugetlb.2MB.rsvd.max` with a byte count or `max`. An explicit reservation limit requires the corresponding file. Specifying the same page size in both interfaces fails.

[OCI rdma](https://github.com/opencontainers/runtime-spec/blob/main/config-linux.md#configLinuxRDMA) takes a map such as `{"mlx5_0":{"hcaHandles":4,"hcaObjects":128}}`. Each count ranges from 0 to 2,147,483,646. To reset a limit use `max` in a single [controller row](https://github.com/gregkh/linux/blob/v6.12.113/kernel/cgroup/rdma.c#L334-L384) such as `mlx5_0 hca_handle=max hca_object=36` for unified `rdma.max` or `write-control`. The [RDMA parser](src/rdma.blood) accepts at most 64 distinct adapters and controller tables below 64 KiB. Names contain 1 to 63 ASCII letters, digits or `._+-` and exclude `.` and `..`. Each adapter must already appear in `rdma.max`. A limit grants no access to hardware.

Both features require the corresponding delegated controller. [Containerd statistics](https://github.com/containerd/cgroups/blob/v3.0.5/cgroup2/stats/metrics.proto#L89-L117) include current and maximum values where readable. The development host delegates CPU, memory and PID controls. Tests here cover absent controllers, staged writes and metrics with fixture files. Successful updates to real HugeTLB and RDMA controllers remain unverified.

`--fdlimit N` lowers the [soft open-file limit](https://man7.org/linux/man-pages/man2/getrlimit.2.html) separately for the supervisor and its filesystem and completion workers, leaving the guest's OCI limits independent. The default `-1` inherits the caller's limits. It never raises the caller's soft limit. This setting applies to subsequent descriptor allocations. A small limit can prevent startup or block control and file requests.

`./runb --boot-times-log ./boot.json do /bin/true` records a [startup timeline](src/boot_times.blood) in the [runsc JSON format](https://github.com/google/gvisor/blob/master/pkg/timing/timing.go#L595-L615). A separate `create` reserves a new private file and leaves it empty until `start`. The supervisor writes the timeline before acknowledging start. Times use the host wall clock and include the wait between commands. The [bootprofile phase names](https://github.com/google/gvisor/blob/master/tools/bootprofile/bootoutput/bootoutput.go#L121-L194) include `Go code running` as a compatibility alias for `Blood code running` at supervisor fork return. The loader interval includes namespace and guest process setup. The final timestamp measures release of the start gate. A detached job records any write error as `bootError` in `debug ID`.

`./runb --final-metrics-log ./metrics.prom do /bin/true` reserves a new private file and writes Prometheus metadata and samples after the guest exits. Existing paths are refused. For detached jobs, the runtime records any write or sync error as `metricsError` in `debug ID`. Abnormal supervisor termination can leave the file empty. Live CPU and memory estimates without cgroups disappear when the process exits.

To collect a time series, select names from `metric-metadata` and supply a new output path.

```sh
./runb --profiling-metrics=/tasks,/syscalls_emulated_total \
  --profiling-metrics-rate-us=4000 --profiling-metrics-log=sample.tsv do sleep 1
```

The [sampler](src/sampling.blood) uses the [runsc tab-separated layout](https://github.com/google/gvisor/blob/master/pkg/metric/profiling_metric.go#L197-L262) with metadata, wall-clock start time, elapsed nanoseconds, columns in request order and collection statistics. `--profiling-metrics-log=-` mixes prefixed, checksummed records with guest stdout. Use a dedicated file for reliable separation. Sampling begins when the guest starts. The default target period is 1,000 µs. Busy intervals can coalesce into one sample. Selecting tasks, memory usage, CPU time or OOM kills adds cgroup or process reads. Selecting only supervisor counters avoids those reads. A slow output can exhaust the bounded queue and stop profiling. Check `profilingError` in `debug ID` for a detached job. At exit the supervisor allows one second for the writer’s acknowledgement.

[Memory reports](src/usage.blood) use bytes. A quick `usage` report splits the total into mapped files and unknown usage. `usage --fd` reads those three counts from a one-time, sealed, non-executable descriptor and prints a single line. The underlying protocol is local to bVisor. `usage --full` also reports anonymous memory, page cache, shared memory under Tmpfs and kernel memory under System. The category totals include Unknown. Processes, File, Kernel and Shared are additional overlapping counters.

With [cgroup v2](https://docs.kernel.org/6.12/admin-guide/cgroup-v2.html), the total is memory.current. Shared memory is counted first when splitting the file charge to avoid double counting mapped tmpfs pages. Counters may lag. Without the memory controller the quick report sums live RSS and a full report reads [proportional set sizes](https://docs.kernel.org/6.12/filesystems/proc.html) from smaps_rollup. These estimates can differ substantially for shared libraries. The process fallback excludes kernel memory and uses RSS for inaccessible mappings.

I/O byte counts use the leaf’s `io.stat` when available. Resource usage comes from cgroup counters when available, with live process estimates otherwise. If a live process reports zero resident pages in [its stat counters](https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html), the sampler tries [smaps_rollup](https://docs.kernel.org/filesystems/proc.html). [Load averages](src/load.blood) use five-second samples of runnable and uninterruptible guest threads. The values in `/proc/loadavg` and `sysinfo` start at zero. The final field in `/proc/loadavg` approximates the last PID using the highest visible thread ID. In [`/proc/stat`](https://man7.org/linux/man-pages/man5/proc_stat.5.html), runnable and blocked counts and context switches cover visible guest threads. Counts can fall after a thread exits. CPU times come from the leaf’s `cpu.stat` or live process ticks. Interrupts and the lifetime fork count report zero. [Network views](src/sysfs.blood) expose private interface details and counters through `/sys/class/net` and selected `/proc/net` paths. `events` streams periodic JSON statistics and reports cgroup OOM kills as they happen. `events --stats` returns a single sample. The local HTTP server exposes `/metrics` and `/healthz`. The endpoint has no authentication.

[Event statistics](src/group_stats.blood) include CPU consumption and throttling in nanoseconds, memory and swap usage, limits and peaks in bytes, the available `memory.stat` counters, PID counts and limits, and packet, byte, error and drop counters for the private interfaces. Interface totals are shared by members of a sandbox. Linux can delay accounting updates. For `memory.max=max`, the event limit reflects the guest's physical memory view. PID and swap limits of `max` use the largest unsigned 64-bit integer.

The [shim](src/shim_events.blood) returns [containerd cgroups v2 metrics](https://github.com/containerd/cgroups/blob/v3.0.5/cgroup2/stats/metrics.proto) with CPU times in microseconds, memory events and peak charges, PID counts, and per-device I/O bytes and operations. The shim also reads [pressure stall information](https://docs.kernel.org/6.12/accounting/psi.html) from the leaf. It reports the 10, 60 and 300 second averages in percent and the cumulative stall time in microseconds. Without a readable control, the corresponding counters can be zero or absent. Inspect the source records directly with `read-control demo cpu.pressure`, `read-control demo memory.pressure` or `read-control demo io.pressure`.

### User systemd scopes

Use `./runb --systemd-cgroup do cat /proc/self/cgroup` on a unified cgroup v2 system with a running user manager. This [standalone CLI mode](src/systemd.blood) requests a [transient scope](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.systemd1.html) with delegation. It talks directly to the current user's manager. UID zero uses the system manager with a generated name under `system.slice`. No persistent unit files are created.

Omitting the OCI path selects an automatically named scope under `app.slice`. For a fixed name, use the three-part OCI convention. For example, `"cgroupsPath":"app.slice:worker:batch42"` selects `worker-batch42.scope`. The slice can be `app.slice`, `background.slice`, or empty for `app.slice`. An existing unit or a missing delegation fails launch. The flag conflicts with `--cgroup-root` and `--ignore-cgroups`.

The scope contains a `supervisor` subgroup and a `guest` leaf. The runtime enables available [delegated controllers](https://systemd.io/CGROUP_DELEGATION/) inside the new scope. Container limits, pause, metrics and updates apply to the guest leaf. The guest sees that leaf as its cgroup root. Systemd collects the transient unit when the last process exits.

### Guest memory locking

Memory locking is disabled by default. For a trusted workload, add `--allow-mlock` before `run` or `create` with a cgroup v2 leaf and explicit limits. For example, set the process [RLIMIT_MEMLOCK](https://man7.org/linux/man-pages/man2/getrlimit.2.html) soft and hard limits to 65,536 bytes, `linux.resources.pids.limit` to 16 and `linux.resources.memory.limit` to 134,217,728. The [budget check](src/memlock.blood) requires at least one page of hard limit, a finite PID and memory ceiling and enough memory for every allowed task to use the hard limit. The caller’s hard limit still applies.

The [workload filter](src/filter.blood) permits `mlock`, `mlock2` with zero flags or `MLOCK_ONFAULT`, and `mlockall(MCL_CURRENT)` with optional `MCL_ONFAULT`. Linux enforces the process limit. `MCL_FUTURE`, `MAP_LOCKED` and `SHM_LOCK` remain disabled. A new `exec` process inherits the lock limit unless it requests an equal or lower hard limit. Updates cannot exceed the launch PID ceiling or lower the memory limit below the launch lock budget.

Release locks with `munlock` or `munlockall` before checkpoint. A nonzero `VmLck` on the init or a descendant prevents saving. Restore with `--allow-mlock` requires compatible saved limits. Leaving the option off keeps future lock requests disabled.

### CLI logging

`--log FILE` appends errors raised after parsing to a regular file. `--log-fd N` takes precedence and uses an inherited writable regular file above descriptor 2 at its current offset. Set append mode on the descriptor for shared logs. `--log-format` accepts `text`, `json` and [`json-k8s`](https://github.com/google/gvisor/blob/master/pkg/log/json_k8s.go). JSON lines have `time`, `level` and either `msg` or `log` for Kubernetes.

`--debug-log FILE` records command start, completion or error and any enabled syscall trace. `--debug-log-fd N` takes precedence under the same file restrictions as `--log-fd`. Use a different descriptor for each log, coverage output and guest input. Use `--debug-log-format` to select the same three formats independently. `--alsologtostderr` sends diagnostics to stderr too. For example, the following creates a private log for each selected command in an existing directory.

```sh
logs=$(mktemp -d)
./runb --debug-log "$logs/" --debug-command=do,run --debug-log-format=json \
    --strace --strace-syscalls=uname do /bin/uname -s
```

[Debug file patterns](src/cli_logs.blood) support `%COMMAND%` and `%TIMESTAMP%`. A trailing slash adds `runb.log.%TIMESTAMP%.%COMMAND%.txt` using UTC microseconds. Use `--debug-command='!state,events'` to exclude commands. The filter controls the debug file or descriptor, packet summaries and the copy of the syscall trace sent to the user log. Errors still reach stderr. Supply trusted parent directories outside the guest. Logs have no rotation.

### Supervisor diagnostics

Use [diagnostic signals](src/diagnostics.blood) to inspect or stop one supervisor. Send the selected signal to the supervisor PID shown by `debug ID`. The PID in `state ID` refers to the guest. Signals sent through the runtime's `kill` command also target the guest.

* `--dump-goroutines-signal=10` requests a live snapshot. Blood has no Go goroutines. The report includes the container status, platform, intercepted call count, listener and wait counts, asynchronous I/O queues and, by default, guest process and thread statistics. It omits command lines, process names, addresses and host PIDs. Enumeration stops at 256 processes or 256 threads. Check `partial` for an incomplete snapshot.
* `--traceback=system` includes guest threads and internal queue and worker counts. Use `all` to omit internal details, `single` for the guest init leader or `none` for counters without task records. The [numeric aliases](https://pkg.go.dev/runtime#hdr-Environment_Variables) 0, 1 and 2 mean `none`, `all` and `system`. Each thread has its guest PID, guest TID, state and the syscall name if the kernel [reports a number](https://man7.org/linux/man-pages/man5/proc_pid_syscall.5.html). These are observations at signal handling time. Blood provides no Go stack unwinding or crash mode.
* `--panic-signal=12` writes the same snapshot and sends SIGKILL to the guest init through a pinned descriptor. The supervisor still completes its exit handling. Each signal accepts USR1, USR2, 34 through 64 or `-1` (disabled). The two active signals must differ. They require a responsive supervisor.
* `--panic-log FILE` appends JSON lines using the [debug file pattern](#cli-logging). Alternatively `--panic-log-fd N` selects a dedicated inherited writable regular file above stderr. With diagnostics enabled and no destination specified, reports go to `panic.log` in the container state directory. Deleting that state removes the default log.

Use `--ref-leak-mode=log-names` to check [supervisor descriptor ownership](src/ref_audit.blood) for each syscall handled by the seccomp notification dispatcher. `log-traces` adds the Blood dispatcher function and the [coverage source location](#dispatcher-coverage) when one exists. The default is `disabled`. Output goes to the same JSON-lines destination as `--panic-log`, by default `panic.log` under the container state directory. Use a separate output file if that directory will be deleted automatically.

* The audit compares the supervisor’s open descriptor numbers before and after each notification. A newly occupied slot must belong to a known runtime object, for example a cached proc file, registered ring buffer table, signal registration or pending receive. The first 128 unexplained slots generate `ref-leak` records with their type, number and syscall. The runtime leaves those descriptors alone.
* A final `ref-check` record counts completed checks, skipped checks, newly retained slots and suspected leaks. A failed scan or more than 16,384 descriptors skips that check. The audit adds two procfs directory scans per notification and is intended for diagnostics. It can miss a descriptor reused at the same number, a long-lived owner that was never released, or changes outside the dispatcher. It does not inspect guest descriptors, memory allocations or worker processes.

The [watchdog](src/watchdog.blood) is opt-in. Set `--watchdog-action=log` to report an unresponsive supervisor or `--watchdog-action=panic` to write a report and kill that supervisor. A separate confined worker checks the supervisor's event loop over a private socket. In panic mode it holds a PID descriptor for that supervisor and can send only SIGKILL through it. Loss of the worker terminates the workload. An unresponsive supervisor cannot publish normal final metrics or exit status.

The response deadline is three minutes by default. `--watchdog-timeout=30s` sets it explicitly and enables logging if no action was supplied. Durations range from one second to one hour. A startup delay of 30 seconds generates a warning only. Repeated warnings for one stall are a minute apart. The watchdog monitors event loop progress, so it can report slow synchronous operations such as a large checkpoint. A guest waiting on I/O or paused through the runtime leaves the loop responsive. This check cannot identify an individual Linux syscall consuming excessive CPU.

### Live tracing

Start with `--strace --strace-syscalls=uname,socket` to log only these two calls. With tracing enabled at launch, change the selection live using `debug --strace=openat,statx ID`, `debug --strace=off ID` or `debug --strace=all ID`. The names must refer to supervised calls. If tracing was disabled at launch, use a file trace session.

Launching with `--strace` or `--debug` adds entry notifications for `read`, `write`, `pread64`, `pwrite64`, `pipe`, `pipe2`, `dup`, `dup2`, `dup3`, `eventfd`, `eventfd2`, `timerfd_create`, `inotify_init`, `inotify_init1`, `fork` and `vfork`. The guest performs the I/O under its own credentials. Live filtering changes which events get recorded. It cannot remove the notification overhead. Launch without tracing for normal I/O performance.

`--strace-log-size=N` opts into [diagnostic argument logging](src/trace_data.blood). The default is zero. A positive value up to 4,096 logs at most N bytes per call from selected pathnames, writes, `sendto`, System V message sends and UTS names when these calls reach the supervisor. A line can include `path_hex` or `data_hex`, with `...` for truncation. A failed copy yields `path_fault` or `data_fault`. These are entry snapshots. A later syscall can fail or use different bytes. **These logs can contain private data.** Protect stderr and the debug file. The user log and file trace sessions never receive these bytes.

`--strace --strace-event` routes selected calls to the `sentry/strace` point in [local trace sessions](src/trace.blood). Subscribe to it with `{"name":"sentry/strace"}` in the points list. Each event includes `syscall` and `name` along with the guest thread ID and source position. The filter can still change through `debug --strace`. An independent per-syscall subscription such as `syscall/uname/enter` can produce a second event. With no subscriber the runtime discards filtered events. This mode omits the diagnostic and user-log copies of those calls.

`trace metadata` lists supported event names. A trace config selects points and a fresh output file. The runtime writes bounded JSON lines with monotonic time, container ID, guest thread ID, event name and exit status. The limit defaults to 16 MiB. Inspect record and drop counters with `trace list`. Socket sessions work in all network modes without `--strace`. Both `syscall/socket/enter` and the `socket_requests_total` metric count requests reaching the supervisor. Calls rejected by the kernel filters do not generate these events.

```sh
work=$(mktemp -d)
cat >"$work/config.json" <<EOF
{"name":"watch","output":"$work/events.jsonl","maxBytes":1048576,
 "points":[{"name":"syscall/uname/enter"},{"name":"sentry/task_exit"}]}
EOF
runtime run -d -b "$bundle" traced
runtime trace create --config "$work/config.json" traced
runtime exec traced /bin/uname -r
runtime trace list traced
runtime trace procfs traced
runtime trace procfs --format=json traced
runtime trace delete --name watch traced
cat "$work/events.jsonl"
runtime delete -f traced
```

`trace procfs ID` prints `PROCFS DUMP` and one JSON object per live process, each preceded by a blank line. The [collector](src/proc_dump.blood) reports guest PIDs, credentials, memory usage in KiB, process group and session IDs, start time in Unix nanoseconds at tick resolution, arguments, executable, working directory, open files, mappings, the guest cgroup root and `RLIMIT_NOFILE`. Environment values are omitted. Use `trace procfs --format=json ID` for the compact task array used by `debug --ps --format=json`.

The detailed dump requires a running or paused guest. Collection is best effort during concurrent exec, file changes and process exit. It skips unavailable executables and omits argument vectors with invalid UTF-8. The limits are 256 processes, 4,096 descriptors, 1 MiB of descriptor names, 16,384 mappings and 8 MiB of output. Per-process limits are 128 KiB of command line and less than 2 MiB of raw mapping records. Larger dumps return an error.

### Startup and remote tracing

`--pod-init-config FILE` creates the `Default` session before the guest begins execution. The [remote sink](src/pod_trace.blood) speaks version 1 of the [gVisor seccheck protocol](https://github.com/google/gvisor/tree/master/pkg/sentry/seccheck/sinks/remote) over a local Unix `SOCK_SEQPACKET` connection. The receiver must be listening before launch. Keep its socket path in a trusted directory. **The start record contains the command line.**

```json
{
  "trace_session": {
    "name": "Default",
    "points": [
      {"name": "container/start", "context_fields": ["container_id", "time"]},
      {"name": "sentry/task_exit", "context_fields": ["container_id", "thread_id", "is_exec_session"]}
    ],
    "sinks": [{"name": "remote", "config": {"endpoint": "/run/user/1000/events.sock"}}]
  }
}
```

For `trace create --config FILE ID`, use just the object inside `trace_session`. Attach before `start` to observe the start event. Use `trace list ID` to inspect byte, record and drop counts. Use `trace delete --name Default ID` to disconnect. Replacement with `--force` requires successful setup of every required receiver before replacing the live session.

The session accepts up to eight remote sinks at distinct local socket paths. The controller sends all version requests before waiting for replies and uses one two-second deadline. Set `ignore_setup_error` on an optional sink to keep the other receivers active if it fails. Packet headers report each receiver’s own dropped count. `trace list` sums deliveries, bytes and drops across all receivers.

The lifecycle points cover container start and exits of init and runtime-launched exec tasks. The exit status uses the Linux wait encoding. Context fields are optional. The start message includes ID, working directory, arguments and terminal mode. Environment fields are unsupported. The session option `ignore_missing` skips unknown points and fields. The sink option `ignore_setup_error` allows launch to proceed without a receiver. Each event has a 64 KiB packet limit. A full or disconnected socket drops the event.

The sink also supports typed [syscall entry messages](https://github.com/google/gvisor/blob/master/pkg/sentry/seccheck/points/syscall.proto). Use a name such as `syscall/socket/enter`. The supported calls are `socket`, `setuid`, `setgid`, `setresuid`, `setresgid`, `read`, `write`, `pread64` and `pwrite64`. An I/O point in the launch config enables entry notifications for the four I/O calls. It sends only the requested events. The descriptor and fork points `pipe`, `pipe2`, `dup`, `dup2`, `dup3`, `eventfd`, `eventfd2`, `timerfd_create`, `inotify_init`, `inotify_init1`, `fork` and `vfork` can each be enabled independently at launch. Attaching one of those points later requires that specific launch point or `--strace`. To attach an I/O point later, launch with at least one such point or with `--strace`. Records include scalar arguments, such as the numeric descriptor, requested length and file offset. They omit payloads, pointer values and descriptor paths. Calls rejected by a kernel filter are invisible to the receiver.

Run `python3 tests/pod_trace.py ./runb runsc` to exercise the [same receiver](tests/pod_trace.py) with both runtimes. It checks the version handshake, wire headers, container identity, timestamps, arguments, a write event and exit status on an identical OCI workload. It tests one and two receivers, builds a small C guest to verify the twelve descriptor and fork points and checks the detailed process dump for `/bin/sleep`.

### Dispatcher coverage

At launch, pass `--coverage-report PATH` to create a new private report. The supervisor writes it on normal shutdown. Each line identifies a distinct syscall reached in [the dispatcher](src/kernel.blood) or [the task table](src/application_tasks.blood), with one-based start and end positions. It includes requests from exec jobs on that supervisor. For an already open writable regular file, use `--coverage-fd N` with a descriptor above stderr that is separate from any descriptors passed to the guest. Keep both kinds of output outside guest mounts.

```sh
reports=$(mktemp -d)
./runb --coverage-report "$reports/hits" do /bin/uname -s
cat "$reports/hits"
./runb symbolize --all
```

Syscall entry records in a [trace session](#live-tracing) have a `pc` field. Pipe those hexadecimal values, one per line, to `./runb symbolize` to print each ID followed by its source range. The IDs are synthetic and incorporate a fingerprint of `src/kernel.blood`. Use the same build for tracing and lookup. Unknown IDs fail. `--all` lists every supported branch including those behind optional flags. Coverage measures dispatch only. It omits the rest of the runtime, operations handled entirely by Linux and guest instructions.

After editing `src/kernel.blood` or `src/application_tasks.blood`, run `python3 tests/coverage_map.py --write` to update [the embedded map](src/coverage_sites.blood). The integration suite verifies the map against the source.

### Profiling

For a [lifetime profile](src/lifetime_profile.blood), put the flags before `create`, `run`, `restore`, `do`, `bwrap` or `sandboxexec`. Choose any combination of pprof files with `--profile`. The Chrome counter trace can also run on its own.

```sh
./runb --profile --profile-cpu cpu.pb.gz --profile-heap heap.pb.gz \
  --profile-block block.pb.gz --profile-mutex mutex.pb.gz --trace trace.json \
  run -b "$bundle" demo
go tool pprof -top cpu.pb.gz
```

Each output must be a new regular file. The client creates it with mode 0600. Sampling starts when the container runs, including after a separate `start`. The supervisor takes a snapshot about every 20 ms and writes at shutdown before publishing the stopped state. An abrupt supervisor exit can leave incomplete files. The profiler adds procfs work to the event loop. A slow sample can delay guest system calls.

* CPU values measure changes between observations of the same task. The heap file retains the latest observed RSS and mapped brk heap size per task, including exited tasks. `--profile-heap-rate=N` records the first observation and updates it after a change of at least N bytes in either value. Zero updates every sample. This approximates memory activity at process granularity. It cannot count individual allocations. Blood has no Go collector, so `--profile-gc-interval` only accepts zero.
* The trace retains up to 8 MiB of counter events. `debug ID` reports `profileSamples`, `profileMissed`, `traceDropped` and `profileError` after exit. A nonzero error describes a profiling failure. The guest retains its exit status. Metric sampling has separate `profilingError` reporting.

Use `runtime debug --profile-cpu cpu.pb.gz --profile-heap heap.pb.gz --trace trace.json --duration 5s --delay 2s demo` to collect all three files in one pass. CPU and trace share a sampling window. The delay schedules a single heap snapshot relative to the start. Each output must be a new file. Replace the container ID with `--pid N` to look up the supervisor PID printed in the `supervisor` field of `runtime debug demo`. Lookup is restricted to live records under the selected state root.

Add `--profile-block block.pb.gz` and `--profile-mutex mutex.pb.gz` to the same debug command, or use `runtime profile block --duration=2s --output block.pb.gz demo` and `runtime profile mutex --duration=2s --output mutex.pb.gz demo`. The [sampler](src/profile_waits.blood) checks up to 256 guest threads every 20 ms. It groups [sleeping threads](https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html) by name, guest process and thread ID, start time and [current syscall](https://man7.org/linux/man-pages/man5/proc_pid_syscall.5.html). Inspect estimated thread time with `go tool pprof -top block.pb.gz` or observation counts with `-sample_index=samples`. Each observation contributes the time since the previous sample. Two threads sleeping for the same second contribute two seconds.

The block profile includes deliberate sleeps and I/O. The mutex profile selects [futex waits](https://man7.org/linux/man-pages/man2/futex.2.html), which include condition variables and other synchronization. Neither profile identifies a lock owner. Sampling can miss short waits and threads that exit between observations. If the syscall is unreadable, the block profile labels the observation `unknown` and the mutex profile omits it.

`runtime profile cpu --duration 5s --output cpu.pb.gz demo` measures user and kernel CPU time for tasks visible during the window. `runtime profile heap --delay 100ms --output heap.pb.gz demo` takes one sample of mapped brk heap size and total RSS. Both produce [pprof files](https://github.com/google/pprof/blob/main/proto/profile.proto) with process names as logical frames. Inspect them with `go tool pprof -top cpu.pb.gz`. There are no function call stacks, allocation counts or Go runtime profiles.

`runtime profile trace --duration 1s --output trace.json demo` writes Chrome trace counters for CPU time, RSS and threads. [The collector](src/profile.blood) samples approximately every 20 ms, including the supervisor and any filesystem worker. Short-lived tasks and their final ticks may be missed. Use integer milliseconds or seconds up to ten minutes. Omit `--output` to write the profile to standard output.

## Filesystem snapshots

A filesystem image can include a writable root overlay, writable tmpfs mounts except `/dev`, and private bind volumes. The following example uses the private `/tmp` supplied by the projected system root.

```sh
snapshot=$(mktemp -d)
runtime run -d --bundle "$bundle" origin
runtime exec origin /bin/sh -c 'echo saved >/tmp/note'
runtime fscheckpoint --path /tmp --image-path "$snapshot" origin
runtime wait origin
runtime delete origin
runtime run -d --bundle "$bundle" --fs-restore-image-path "$snapshot" restored
runtime read restored /tmp/note
runtime delete -f restored
```

Repeat `--path` for additional mountpoints or use `--path all-tmpfs` and `--path all-volumes`. The default `--path /` requires a root overlay on a real bundle rootfs. **Writable standalone OCI bundles and Docker containers use private memory layers by default.** Writes are visible to the running guest and `exec` tasks. Stopping the container discards the upper layer. A fresh start sees the original image. Host-side `docker cp`, `docker diff`, `docker commit` and `docker export` operate on engine storage and can miss guest changes. Use named volumes or explicit bind mounts for data that must survive. Writable mounts grant access to persistent storage and need their own quotas. The default requires OverlayFS support in user namespaces. If the layer cannot be mounted, startup fails. The runtime refuses to mount host `/` writable.

* The [legacy `--overlay` switch](https://github.com/google/gvisor/blob/master/runsc/config/config.go) selects `--overlay2=all:memory`. It conflicts with an enabled `--overlay2`.
* `--overlay2=root:memory` creates a volatile OverlayFS upper on tmpfs for the rootfs.
* `--overlay2=all:memory,size=64M` also protects writable bind mounts. Directory changes use a separate upper per mount. Single regular files are copied at launch. All upper layers and copies share one tmpfs size limit. The size is optional and accepts bytes or a K, M or G suffix. Read-only binds stay read-only. Recursive directory binds and special files are rejected for writable volumes in this mode. With the system projection this flag covers writable binds only.
* To restore a private bind image, specify `--overlay2=all:memory` again and supply the same lower directory or file. Root-only export excludes every child volume. A trusted operator can select `--overlay2=none` on the CLI or `BVISOR_SHIM_OVERLAY=none` in the Docker shim environment to write directly to the underlying writable root. Native containerd snapshots retain their configured storage policy.

Use a fresh image directory. [The exporter](src/snapshot.blood) pins mountpoints, freezes tasks and excludes child mounts, including host binds. The image contains `image.json` and one tar archive per selected mount. Restore with the same base and mount layout. Both `run` and `create` accept repeated `--fs-restore-image-path` for disjoint images. These start the program from the beginning. `--leave-running` keeps the source container alive. `tar rootfs-upper --file PATH ID` exports a live upper without freezing it.

To seed a writable bundle from a trusted [runsc upper tar](https://github.com/google/gvisor/blob/master/pkg/sentry/fsimpl/tmpfs/tar.go), set the OCI annotation `dev.gvisor.tar.rootfs.upper` to an absolute path and pass `--allow-rootfs-tar-annotation` before `run` or `create`. This enables a private memory overlay. An explicit `--overlay2=none`, a read-only root, the system projection or a second root image causes launch to fail. The archive path must be a regular file without symlink components. For a named CRI container, append `.<name>` to the annotation key, using the mapped name if `dev.gvisor.container-name-remap.<id>` supplies `name=mapped`. Unnamed shared sandboxes ignore the unqualified key.

The standalone [tar exporter](src/archive.blood) writes paths starting with `./`, character device 0:0 records for deletions and a PAX opaque flag for directories that hide lower entries. Avoid unpacking these directly onto a host. The [importer](src/tar_import.blood) supports these records, regular files, directories, FIFOs, symlinks and hard links to earlier regular files, symlinks or FIFOs. The exporter uses [readlinkat](https://man7.org/linux/man-pages/man2/readlink.2.html) on the pinned symlink. Restore [pins the symlink itself](https://www.man7.org/linux/man-pages/man2/openat2.2.html) and uses [linkat with an empty path](https://github.com/gregkh/linux/blob/v6.12.113/fs/namei.c#L4589-L4600). Neither operation follows its target. A link to an earlier 0:0 whiteout recreates a deletion. Parents must appear first. Both archive types use [local PAX headers](src/archive_pax.blood) for long and non-ASCII names and link targets. They accept decimal modification times with up to nine fractional digits. GNU long-name records and arbitrary devices are unsupported. Filesystem checkpoint images retain their own whiteout format.

Standalone upper archives carry [guest `user.*` attributes](src/archive_attributes.blood) on regular files and directories in [runsc’s PAX format](https://github.com/google/gvisor/blob/master/pkg/sentry/fsimpl/tmpfs/tar.go). Empty and binary values survive, including through hard links. The [exporter](src/archive_upper_attrs.blood) includes an attribute when its pinned name still identifies a visible upper entry. It skips lower-only files, deleted names and child mounts. Avoid concurrent changes during live export. Attribute names containing `=` or starting with `user.overlay.` cannot be exported. Each local PAX header is limited to 1 MiB. Combined process and filesystem images use the [separate attribute file](src/saved_attributes.blood).

Set `--tar-timestamp-resolution=nanoseconds` when launching the container to preserve [nanosecond modification times](src/archive_time.blood) in both archive types. The default `seconds` rounds to the nearest second. A fractional time adds a local PAX header of about 1 KiB unless another field already needs that header. The importer reads either resolution automatically. Process restore checks each [archived descriptor](src/saved_layers.blood) at the original archive’s precision, even when the new container uses a different setting. Older manifests without this field used truncation.

Run `python3 tests/root_tar.py --runsc /path/to/runsc` to [test both directions](tests/root_tar.py) at both resolutions. With `--proxy shared` this checks bVisor’s shared proxy against runsc’s exclusive gofer because runsc disallows an overlay on a shared root.

The supervisor rolls back its pause on a failed export, client disconnect or 60-second commit timeout. A previously paused container stays paused on rollback or successful `--leave-running`. Subscribe before an export with `wait --checkpoint ID` or `wait --fscheckpoint ID`. The former waits for the next process image and the latter for the next filesystem image, including a combined capture. Restore is synchronous. `wait --restore ID` and `wait --fsrestore ID` check that the corresponding restore was performed. `wait --resume ID` checks that the container is running.

The [archive format](src/archive.blood) supports regular files, directories, symlinks, FIFOs, hard links to regular files, symlinks or FIFOs, overlay whiteouts and opacity markers. [Restore](src/archive_links.blood) preserves stored modification times, recreates holes for full zero pages and verifies hard links against earlier entries in the same archive. FIFO contents, open endpoints, ownership and general xattrs are omitted. Relative names and symlink targets can each occupy up to 4,095 UTF-8 bytes. Each layer indexes at most 262,144 distinct hard link targets and 262,144 directories with up to 128 MiB of names in total. Upper layers reserve `.wh.` names. Restore only trusted images created by this runtime.

Both archive types support [GNU PAX sparse 1.0](src/archive_sparse.blood) as used by [runsc](https://github.com/google/gvisor/blob/master/pkg/sentry/fsimpl/tmpfs/tar_sparse.go). Files can have a logical size of up to 1 TiB when the stored payload, including the map, fits in the ustar field of less than 8 GiB. The exporter uses [reported holes](https://man7.org/linux/man-pages/man2/lseek.2.html) to omit at least one page even when streaming to stdout. It falls back to dense encoding for filesystems without hole reporting and maps over 512 KiB. Restore checks the entire map, including offsets, lengths, padding and stored byte count, before copying any data. Older dense archives remain readable. Root tar import validates and discards GNU tar’s `atime` and `ctime` fields.

## Experimental process checkpoints

For open files on a proxied lower tree, restore needs `--directfs=false` and the same backing files. [The identity check](src/file_identity.blood) verifies the source device, inode and change time through the worker, then validates file metadata again after entering the restored guest root. Mount numbers can change between runs. Checkpoint files contain private source metadata and process memory. Protect them from other users.

`checkpoint` saves the memory, general registers and x86 extended state of a supervised process, its threads or a [family of forked processes](#forked-processes). The image contains private memory and environment data. Protect it like a credential and use only images from a trusted source. This example resumes an interrupted sleep with new standard descriptors.

```sh
image=$(mktemp -d)
runtime run -d -b "$bundle" sleeper
sleep 0.1  # Allow the guest to enter its timed wait.
runtime checkpoint --image-path "$image" --compression=flate-best-speed --fs-checkpoint-paths=/tmp sleeper
runtime wait sleeper
runtime delete sleeper
runtime statefile "$image/state.img"
runtime restore -d -b "$bundle" --image-path "$image" --fs-restore-image-path "$image" resumed
runtime state resumed
runtime delete -f resumed
```

[The supervisor](src/context.blood) stops each guest thread with [ptrace](https://man7.org/linux/man-pages/man2/ptrace.2.html). A successful export terminates the source with a reported status of zero unless `--leave-running` was supplied. Repeat `--fs-checkpoint-paths` to capture more mounts. A combined export keeps the process stopped while the controller writes the archives. On failure the supervisor releases its stop.

`--state-engine=graph` keeps the default JSON metadata. `--state-engine=wire` selects a [compact format](src/image_wire.blood) with fixed-width mappings and binary records for common file descriptions. Nested socket, timer and other complex records retain their typed JSON. Pass the flag before `run`, `create` or `restore` to set the default for future checkpoints. An explicit flag before `checkpoint` overrides it for that save. Both `restore` and `statefile` detect the encoding from the file. `statefile --get=state_engine` reports the format and `--get=metadata_bytes` reports its size without registers, memory or descriptor payloads. Both formats retain the 1 MiB metadata limit. Older bVisor readers reject wire images.

The default `--compression=none` skips zero pages using sparse files. [Compressed images](src/saved_compression.blood) use Blood’s DEFLATE codec at level 1. Memory and descriptor payloads have separate sequences of independently checked zlib streams with at most 256 KiB of output per block. `statefile --list` and `statefile --get KEY` expose selected metadata, including `threads`, `compression`, `memory_bytes`, `shared_bytes`, `reused_bytes`, `descriptors` and `descriptor_bytes`. Inspecting a compressed image verifies the blocks. The local formats differ from runsc’s state files.

Use a compatible CPU and the same filesystem. The default restore policy checks the launch arguments and process settings. A different path to the same executable name is accepted. Restore accepts changes to [`env` and `oomScoreAdj`](https://github.com/google/gvisor/blob/master/runsc/specutils/restore.go#L512-L526). The new OOM adjustment applies at launch. Saved memory, including the process environment, remains unchanged. See the [guest checkpoint interface](#guest-checkpoint-interface) for access to the new specification. The limits are 1 GiB across 1,024 mappings, 1 MiB of JSON metadata, 512 descriptor entries beyond stdio including temporary file references, and 64 MiB of descriptor payloads. [The loader](src/checkpoint.blood) builds a sealed ELF in memory. A [temporary entry segment](src/resume_entry.blood) sets up the [address bounds, auxiliary vector, task name](src/saved_layout.blood), [growing stack](src/saved_stack.blood) and close-on-exec flags. The supervisor verifies these operations, restores the CPU state and detaches before the saved application resumes. The program break is reconstructed from page boundaries. A break inside the last heap page can be rounded up.

The image includes the working directory, umask, ignored and blocked signals, [custom signal handlers and per-thread alternate stacks](src/saved_signals.blood), [native AIO contexts, pending polls and unread completions](src/saved_aio.blood), synthetic boot ID and uptime, [System V message queues and semaphore sets](src/saved_ipc.blood) without blocked waiters, session keyring metadata and virtual NUMA policies and bindings. Use `statefile --get aio_contexts`, `statefile --get aio_events` and `statefile --get aio_polls` for native AIO queue counts. Each pending poll and its optional notification counter need a matching open description in the guest. The `io_rings`, `io_fixed_slots`, `io_eventfds`, `io_polls` and `io_timeouts` fields count io_uring instances, allocated file slots, eventfd registrations, pending polls and timers. The `numa_initial` and `numa_mode` keys report the initial and current PID 1 policies. `numa_threads` counts overrides on other tasks and `numa_ranges` counts bindings across all processes.

The image prefix records the newest required feature. `RB65` is the default. `RB66` adds queued signals, `RB67` adds the [guest UTS permission](#guest-hostname-and-domain-name), `RB68` adds interval timers, `RB69` adds System V shared memory, `RB70` adds semaphore adjustments owned by fork descendants, `RB71` adds advisory file locks, `RB72` adds independent opens and access modes for memfds, `RB73` adds POSIX timers and `RB74` adds virtual route sockets. `RB75` adds unbound and abstract Unix sockets. `RB76` adds Unix socket nodes on selected private tmpfs mounts. `RB77` adds accepted Unix connections. `RB78` adds filesystem datagram traffic and datagram sockets connected to themselves. `RB79` adds virtual diagnostic sockets. `RB80` adds per-thread io_uring indices. `RB81` adds bound clients of Unix listeners. `RB82` adds pending Unix connections. `RB83` adds unbound IPv4 and IPv6 sockets, bound TCP sockets before listen or connect and UDP traffic sent to the originating socket. `RB84` adds io_uring buffer groups and user-managed buffer rings. `RB85` adds idle private PTY pairs. `RB86` adds Internet socket timers and buffer settings. `RB87` adds filesystem change watches. `RB88` adds watches whose targets have no open application descriptor. `RB89` adds open named FIFOs on private tmpfs. `RB90` adds child subreapers and parent-death signals. `RB91` adds device monitors and netlink credential settings. `RB92` adds netlink packet information and broadcast error settings. `RB93` adds unaccepted TCP connections. `RB94` adds UDP packet metadata. `RB95` adds absolute timerfds. `RB96` adds epoll watches on fork replacements. `RB97` adds strict netlink checks, `RB98` adds connected netlink sockets and `RB99` adds absolute POSIX deadlines for `SIGEV_NONE`. `R100` adds UDP extended error settings while keeping the four-byte prefix. `R101` saves single-issuer rings. `R102` adds further standard signals. `R103` allows TCP clients to share a local port across distinct connections. `R104` records rings created in another address space. `R105` preserves absolute deadlines for blocked signals. `R106` preserves queued one-shot POSIX timer signals. `R107` identifies [rings with adjacent producer counters](src/uring.blood). `R108` adds [local TCP read shutdown](src/saved_tcp.blood). `R109` adds [UDP shutdown](src/saved_udp_shutdown.blood). `R110` adds [shutdown of Unix packet pairs](src/saved_packets.blood). `R111` adds [shutdown of other Unix endpoints](src/saved_unix.blood). `R112` adds [TCP readiness watches](src/saved_aio.blood) for native AIO and io_uring. The `tcp_polls` key counts all such watches across both interfaces. `R113` adds [cbreak terminals](src/saved_pty.blood). `R114` adds [child memory protections](src/fork_protection.blood). `R115` adds TCP corking and send thresholds. `R116` adds the TCP receive queue hint. `R117` adds Internet socket receive thresholds. `R118` records removal of private guard mappings in children. `R119` adds UDP multicast memberships. `R120` preserves multicast socket settings. `R121` adds UDP original destination reporting. `R122` supports empty inotify instances. `R123` adds UDP path MTU discovery and broadcast settings. `R124` adds Internet socket linger settings. `R125` adds the TCP orphan timeout and deferred accepts. `R126` adds Unix socket options. `R127` records Internet sockets using port reuse. `R128` saves namespace descriptors. `R129` records TCP segment limits and delayed acknowledgments before a connection. `R130` marks images with more than 32 processes, more than 63 additional threads or a live guest ID above 128. `R131` raises the [descriptor table](#open-files-and-events) limit for images with more than 128 entries beyond stdio. `R132` saves TCP IP options. `R133` records TCP Reno overrides. `R134` preserves `SO_PASSCRED` on idle Unix pairs. `R135` supports more than 128 watches in one epoll set. `R136` adds process descriptors for guest PID 1. `R137` adds TCP path MTU discovery. `R138` records explicit [network sysctls](#private-sysctls). `R139` also covers the System V shared memory cleanup setting. `R140` adds synthetic procfs directory handles and positions. `R141` adds [OCI memory policy](#numa-memory-policy), preferred-many, weighted interleave and balancing flags. `R142` records policy overrides outside PID 1 and address bindings in forked processes. `R143` adds per-thread session keyring membership. `session_keyrings` counts empty rings and `session_members` counts all recorded members, including PID 1 when present. `R144` requires the same [CPU affinity stages](#cpu-affinity) on restore. `R145` records the [LINUX32 launch domain](#linux-execution-domains) and the actual domain of each task. The `linux32_tasks` key counts threads reporting `i686`. Restore requires the same launch domain. `R146` adds [private guard and read-only mapping changes](#forked-processes) in descendants. `R147` marks families with more than 64 processes, more than 127 additional threads or a live guest ID above 256. `R148` records explicit [System V message queue and semaphore limits](#private-sysctls). `R149` adds shared memory size and count limits and POSIX queue settings. `R150` saves empty [POSIX message queues](src/saved_mqueue.blood). `R151` adds [proc root handles](src/saved_proc_root.blood) and directory listing settings. `R152` saves nondefault anonymous pipe permissions. `R153` records a nonzero transparent huge page restriction. `R154` adds shutdown on clients waiting for a TCP accept. `R155` covers accepted TCP receive queues above 64 KiB. `R156` allows UDP queues above 64 KiB or 128 datagrams. `R157` covers larger Unix send or receive queues. `R158` adds TCP inline urgent data settings. `R159` records effective TCP window clamps. `R160` adds larger virtual netlink reply queues. `R161` adds private loopback interface bindings. `R162` records a configured OCI seccomp profile. `R163` saves the optional PID 1 peer signal policy. `R164` preserves a listener binding made after a queued TCP handshake. `R165` denotes a different OCI version, root settings, path restrictions or device policy from the generated bundle. `R166` saves stream peek offsets. `RB67` supports pending signals too. It preserves both live names and the permission state of each thread. Restore requires the same configuration and `--platform=ptrace`. The `uts_tasks` key counts the [saved permission records](src/saved_uts.blood). These versions include the [16 Linux resource limit pairs](src/saved_limits.blood) per process. The `resource_limits` key counts these pairs. The loader restores the saved soft and hard values after creating all workers and closing temporary descriptors. A saved hard limit above the new guest’s hard limit aborts restore. A saved soft limit can exceed the launch soft value within that ceiling. CPU time already charged to the original process is lost. Older `RB64` images use launch limits and CPU affinity.

These formats also save the [effective CPU affinity](https://man7.org/linux/man-pages/man2/sched_setaffinity.2.html) of each thread. `affinity_masks` counts these masks. A worker or forked child can be pinned independently. Restore requires every saved CPU ID to be in the new guest’s allowed set. The quota-based CPU count reported to applications is separate from this placement constraint.

[Child supervision](src/child_controls.blood) preserves each process’s [subreaper setting](https://man7.org/linux/man-pages/man2/PR_SET_CHILD_SUBREAPER.2const.html) and the [parent-death signal](https://man7.org/linux/man-pages/man2/PR_SET_PDEATHSIG.2const.html) on each thread of a fork descendant. Serialize changes before checkpointing. The statefile counts are `subreapers` and `parent_death_signals`. The latter counts nonzero guest settings.

On traced applications PID 1 initially reports the runtime’s SIGKILL setting. PID 1, direct `runb exec` jobs and their workers each have an independent [guest setting](src/application_parent.blood). An explicit change, including zero, updates only the calling thread’s value. Fork clears it and exec carries the calling thread’s setting into the new program. The supervisor’s death still terminates the guest with SIGKILL. Checkpoint prefix `R176` preserves explicit settings for PID 1 and its workers. A separate active exec job still prevents checkpointing. A standalone application on notify can restore the leader’s value. Explicit worker values require a traced application. The loader never installs these guest values on the host.

Checkpoint prefix `R177` saves the per-thread [KEEP_CAPS bit](src/application_keep_caps.blood) for traced standalone tasks, including forked processes and their workers. Restore binds each value to its stopped task. The loader leaves real capabilities and securebits unchanged.

Checkpoint prefix `R178` preserves [POSIX queue registrations that survived exec](tests/queue_exec.py). A registration with a nonzero signal keeps its slot reserved after the executable changes. Delivery to the new program stays disabled, including after restore. Signal-free registrations can still use `R175` if no other feature requires a newer image.

[Native scheduling settings](src/saved_schedule.blood) include each task’s Linux nice value, `SCHED_OTHER`, `SCHED_BATCH` or `SCHED_IDLE` class and I/O priority. They are separate from Blood’s emulated `sched_setattr` state. Restore can reduce priority within the supported classes. A request to increase CPU or I/O priority over the launch settings aborts restore. Older images without these fields keep the launch settings.

[Pending signals](src/saved_pending.blood) can include up to 64 blocked self-signals and one-shot timer signals in total across the guest. Supported numbers are 1 through 8, 10 through 17, 23 through 31 and 34 through 64. This includes `SIGHUP`, `SIGINT`, `SIGTERM` and `SIGWINCH`. Ordinary senders must use the self-signal or queued-signal APIs. Faults, periodic timer notifications and [stop or continue events](https://github.com/gregkh/linux/blob/v6.12.113/kernel/signal.c#L853-L889) cannot be replayed. Block process-directed signals on every thread. Thread-directed signals must be blocked on the target thread. The loader preserves private and shared queues, including [queued values](https://man7.org/linux/man-pages/man2/rt_sigqueueinfo.2.html), for consumption through `signalfd` or the ordinary signal APIs. Use `statefile --get pending_signals` to count them. A denied replay syscall aborts restore. A queue with `SIGUSR1`, `SIGUSR2` or realtime signals requires at least `RB66`. Other supported signals require `R102`.

[POSIX timers](src/saved_posix.blood) support realtime, monotonic and boottime clocks. Each process may use [SIGEV_NONE, SIGEV_SIGNAL or SIGEV_THREAD_ID](https://man7.org/linux/man-pages/man2/timer_create.2.html) with a live target in the same process. Use `statefile --get posix_timers` to count the timers in the image. The loader preserves timer IDs, notification payloads and periods. For [absolute timers](https://man7.org/linux/man-pages/man2/timer_settime.2.html) with `SIGEV_NONE`, it restores the original deadline on the guest clock. A future absolute signal timer also keeps its deadline if its signal is supported for replay, blocked by every thread in its process and not ignored. A one-shot can expire while the image is stored. Periodic timers keep their phase. `statefile --get absolute_posix_timers` counts these timers. `statefile --get absolute_signal_timers` counts only the signalling subset. Other timers restart from the estimated remaining duration at checkpoint.

* A [queued one-shot expiry](src/saved_timer_events.blood) requires a matching live, disarmed timer with its signal blocked by every thread in the process. Each expiry needs a unique signal number within its own pending queue. Different threads and the process-wide queue can use the same number. The loader arms the timer for one nanosecond and verifies its target, ID and payload. It rechecks the order and contents of ordinary signals before resuming the application. `statefile --get pending_timer_signals` counts these events. They also count toward `pending_signals`.
* Keep timer IDs below 128 in each process. The family can have up to 128 live timers. It can use up to 256 slots counting gaps before each process’s highest live ID. [Restore](src/resume_posix.blood) creates and deletes an unarmed timer for each gap. New timer IDs allocated by the application after restore can differ.
* The supervisor matches [recorded settings](src/posix_watch.blood) with [live timer records](https://man7.org/linux/man-pages/man5/proc_pid_timers.5.html). For timers managed in Blood, restore uses the start time recorded during sealed replay. For native timers, serialize changes and keep inputs stable for the duration of the syscall. Reapply a valid setting after an unsuccessful native call. Reset periodic signal timers after expiration and consume their pending signals before checkpointing. The previous [overrun count](https://man7.org/linux/man-pages/man2/timer_getoverrun.2.html) is unavailable. A timer with an unsupported clock, thread target or notification type prevents capture.

[Process timers](src/saved_interval.blood) include one [real interval timer](https://man7.org/linux/man-pages/man2/getitimer.2.html) per process, set by any thread through `setitimer(ITIMER_REAL)` or [alarm](https://man7.org/linux/man-pages/man2/alarm.2.html). Check `statefile --get interval_timers` for the count. Each timer keeps its period and estimated remaining duration. The runtime measures from syscall entry using the monotonic clock. On systrap and ptrace, [interval changes](src/application_interval.blood) stay in the original thread until Linux completes the syscall. A firing alarm can therefore interrupt another wait without canceling its own disarm request. Blood checks the result before recording the deadline. When no output is requested, a failed input copy preserves the old timer. An ambiguous output fault or overlapping changes to the same timer require another successful, isolated update before checkpoint. The notify backend observes the request before continuation. Linux delivers the signal on all three backends. Each timer starts again during loader setup, so time in storage does not count. The `RB68` format can also carry queued signals and UTS state.

* Keep timer updates serialized and their arguments stable. Failed calls, races, scheduling delays and an expiry during capture can affect timing. For a periodic alarm, keep a handler installed and checkpoint between deliveries. A pending `SIGALRM` prevents capture.
* Disarm CPU interval timers and delete CPU-clock POSIX timers before capture. The supervisor tracks at most 128 process owners per timer type. An unreadable setting can require a fresh explicit disarm. Restore needs permission to run `setitimer` under the guest filters, even for an original `alarm` call.

### Thread groups

A [threaded checkpoint](src/saved_workers.blood) supports up to 255 worker threads distributed across PID 1 and its [fork descendants](#forked-processes), in addition to one leader per process. It records each thread's general and extended registers, name, guest ID, signal mask and [libc registrations](src/saved_thread.blood). The [restore loader](src/resume_workers.blood) recreates the workers before releasing the application. Check the count with `statefile --get threads`.

* Use a stable group of glibc pthreads with guest IDs up to 512. The threads must share the address space, descriptor table, filesystem context and signal dispositions. The supervisor reads [bounded numeric directory entries](src/proc_numbers.blood) for threads and open files. It pins each thread, checks both the thread and group ID in the guest PID namespace before and after each stop, then compares the complete membership lists. It validates the memory map once per process and checks each worker’s instruction pointer, stack and registrations by binary search. It matches the thread-local storage and exit address from [clone](https://man7.org/linux/man-pages/man2/clone.2.html) to each stopped worker. Unsupported clone flags or changed registrations can prevent a snapshot.
* If earlier threads exited, the loader advances past gaps with one temporary thread at a time. It checks each allocated guest ID and each live worker’s saved pthread TID field. For instance, IDs 1, 3, 8 and 33 restore as four threads. `statefile --get id_gaps` reports the 29 temporary threads needed in this example. A restrictive profile can block the temporary threads. The runtime does not preserve the next unused PID after the highest surviving ID.
* Checkpoint at a barrier. Indefinite [futex waits](https://github.com/torvalds/linux/blob/v6.12/kernel/futex/waitwake.c#L614-L681) used by mutexes, condition variables and joins can restart. [FUTEX_WAIT_BITSET](https://man7.org/linux/man-pages/man2/FUTEX_WAIT_BITSET.2const.html) and [futex_waitv](https://github.com/gregkh/linux/blob/v6.12.113/Documentation/userspace-api/futex2.rst#L55-L67) also support absolute monotonic and real-time deadlines. A vector wait can watch up to 128 words and can omit its timeout. Keep the vector and word mappings stable. Time spent in the image counts toward these deadlines. Keep the timeout structure unchanged during the wait. The scheduler can change wakeup order. Relative timed FUTEX_WAIT, unsupported pending signals and arbitrary changes to thread-local kernel state are unsupported.
* A [Python test](tests/integration.py) checks a four-thread process across two successive checkpoints, including a compressed image. The [native test](tests/thread_state.py) resumes groups of 64, 128 and 256 pthreads waiting on input, a condition variable and a join. It checks two signal deliveries on each worker’s own alternate stack. Workers without alternate stacks can complete their names, robust lists and 32-byte restartable sequence registrations [in parallel](src/resume_batch.blood) within each process. The loader still stops at every syscall entry and exit.

### Forked processes

On traced private workloads, [semaphore adjustments](src/system_undo.blood) belong to an undo list. Fork starts with an empty list unless `CLONE_SYSVSEM` selects the caller’s list. Blood applies [SEM_UNDO](https://man7.org/linux/man-pages/man2/semop.2.html) on the last release, including after a virtual `unshare(CLONE_SYSVSEM)`. For [combined splits](tests/semaphore_detach.py) with `CLONE_FS` or `CLONE_FILES`, Linux receives only the filesystem and descriptor flags. Blood releases the caller’s undo list after a successful split. An OCI profile with argument rules for `unshare` disables this translation. `SETVAL` and `SETALL` clear affected entries. The [checkpoint](src/saved_undo.blood) uses `R174` when sharing requires explicit membership records. Restore validates each member before reconstructing shared owners. `statefile --get semaphore_adjustments` counts outstanding owner and semaphore pairs. Capture rejects blocked IPC operations. The untraced backend tracks one owner per process.

The [System V comparison](tests/compare_systemv.py) tests queue order, ownership, permission changes, shared memory attachments, semaphore batches and combined undo operations with the same empty capability sets. Run `python3 tests/compare_systemv.py --runtime ./runb --strict` against private Linux namespaces. Add `--nonroot` for UID 123 and GID 456, or `--runsc /path/to/runsc` for a gVisor comparison. The notify backend refuses semaphore detachment because it lacks clone and exit stops.

A [fork checkpoint](src/capture_forks.blood) can include PID 1 and up to 127 descendants in a standalone container. Stop at a stable point. Any process can have additional threads within the shared limit of 255 workers. Children need the same executable, System V attachments, initial stack and libc TID address as init. Use normal [fork](https://man7.org/linux/man-pages/man2/fork.2.html) with no subsequent exec. Keep `SIGCHLD` at its default disposition. Parents can wait in `wait4` or `waitid`. Guest IDs up to 512 can have gaps. Each parent must have a lower PID than its children. Nested trees without additional init threads use the `FRK4` or `FZP4` suffix or later.

When only PID 1 has additional threads in a process tree, the suffix is `MIX1` for raw data or `MZP1` for compressed data. A tree with threads in descendants uses `MIX2` or `MZP2`. `statefile --get threaded_descendants` counts those processes. The [restore plan](src/resume_tree.blood) recreates interleaved guest thread and process IDs, including gaps. The `threads` count includes every process leader and each additional thread. `processes` counts only the leaders. The [integration tests](tests/integration.py) check both formats, nested thread groups, per-thread pending signals, timers and a second checkpoint after restore.

* [Child shared mappings](src/fork_views.blood) use `R173`. A child can drop a complete inherited view or create a non-executable [shared file mapping](https://man7.org/linux/man-pages/man2/mmap.2.html). Splitting, moving or replacing a view rebuilds the surviving pieces using matching descriptors in that child. Keep those file descriptors open. The loader uses the file number after any child-specific replacement, including a duplicate left after closing the original. Mapping permissions may be read-write, read-only or inaccessible. Writable views require a memfd or a private file saved with its filesystem. Unchanged views can stay mapped after closing their descriptors, subject to the ordinary capture rules for init. `statefile --get=fork_shared_views` counts new views and `fork_unmapped_views` counts inherited views removed before reconstruction. Both count toward the family limit of 128 mapping changes.
* [Named memory](#anonymous-memory-names) uses `R172`. Capture accepts up to 1,024 ranges in the family on restorable private writable anonymous pages outside the heap, stack and main program. Restore checks names and ranges against each process’s final mappings before reattaching them. `statefile --get=named_mappings` counts the ranges.
* [Per-process memory advice](src/vm_advice.blood) uses `R171`. The supervisor reads [VmFlags](https://man7.org/linux/man-pages/man5/proc_pid_smaps.5.html) from stopped tasks when a guest has requested `MADV_RANDOM`, `MADV_SEQUENTIAL`, `MADV_HUGEPAGE`, `MADV_NOHUGEPAGE`, `MADV_DONTFORK`, `MADV_DONTDUMP` or `MADV_WIPEONFORK`. It restores up to 1,024 active policies across the tree after recreating the existing children. `statefile --get=memory_advice` reports their count. Read-ahead and huge-page flags are hints. Page sizes and cache contents can change. The guest's seccomp profile must allow [madvise](https://man7.org/linux/man-pages/man2/madvise.2.html) during restore. Wipe-on-fork requires ordinary private writable memory outside the executable, data, heap and stack ranges. The loader streams its populated ranges from the sealed image through a 128 KiB buffer. **Checkpoint files include data marked DONTDUMP.** Protect the entire image as sensitive guest memory.
* A child may [grow or shrink its own heap](src/fork_heap.blood). The loader sets each [program break](https://man7.org/linux/man-pages/man2/brk.2.html) after cloning the descendants of that process. The mapping still ends on a page boundary. [Traced processes](src/application_break.blood) also remember the byte address returned by a completed `brk`. An [R185 image](src/saved_break.blood) stores only addresses that the loader would otherwise get wrong. A child may have the same pages as init with a different break. The notify backend and processes with no verified address retain the page boundary. The image suffix is at least `FRK8` or `FZP8`. `statefile --get resized_heaps` counts descendants whose heap end differs from init’s.
* Children may add [private, anonymous read-write mappings](src/fork_maps.blood) and remove all or part of such an inherited mapping. The loader uses [MAP_FIXED_NOREPLACE](https://man7.org/linux/man-pages/man2/mmap.2.html) and checks the returned address. The image records only nonzero pages for fresh allocations. The whole family can have up to 128 additions, removals and protection changes relative to init. Use `statefile --get fork_mappings` for their total. A process-only tree uses `FRK9` or `FZP9`. Full private guard mappings present only in init can also be removed from a child. This includes guards for thread stacks created after a fork. `statefile --get fork_removed_guards` counts these removals. A child may [restrict](src/fork_protection.blood) private anonymous pages to read-only or no access, including guard pages in new allocations. The loader restores the bytes before applying each restriction. Use `statefile --get fork_protections` to count these ranges. A child can split inherited private read-only and guard ranges, remove pages or change their permissions. `fork_reopened` counts inherited protected ranges made writable during setup. Their final permissions and contents are preserved, including private writes followed by a return to the original protection. `fork_removed_readonly` counts whole read-only ranges dropped by descendants. Different private file mappings and changes to executable regions remain unsupported. The limit of 1,024 mappings and 1 GiB applies to each reconstructed address space.
* The [process group and session records](src/fork_groups.blood) use the `FRK7` or `FZP7` suffix. A child can inherit its parent’s session or [start a new one](https://man7.org/linux/man-pages/man2/setsid.2.html). The restore loader creates sessions before their descendants and establishes each [process group](https://man7.org/linux/man-pages/man2/setpgid.2.html) before attaching members. A member may have a lower PID than its leader. Every leader must be alive in the image. Controlling terminals and reparenting across sessions are unsupported. `statefile --get sessions` and `statefile --get process_groups` include init.
* [Fork signal tables](src/fork_signals.blood) use the `FRK6` or `FZP6` suffix. The notify backend accepts inherited handlers with an unambiguous registration history, such as Python’s normal `SIGINT` handler. It checks each process’s caught and ignored masks. Use systrap or ptrace for independent handler changes and alternate stacks. The tracer records up to 128 live fork events with their inherited registrations. Each child may change its own table or disable an inherited alternate stack. The loader sets up descendants before applying their parent's changes. The `signal_handlers` and `signal_stacks` counts include inherited state in each process. Use ptrace again to checkpoint a restored tree with different handlers or alternate stacks.
* Each child can have its own working directory, file creation mask and resource limits. The path must resolve to that directory at checkpoint and remain accessible in the restored guest. When a child differs from init, the new child runs `chdir` or `umask` under the guest filters. A denied setup call aborts restore. These images need a reader that understands `RB65FRK3` or `RB65FZP3`.
* The image stores the parent's mappings once. A child may differ on private writable pages and on protected private pages that can be made writable during setup. Across children, up to 4,096 changed ranges and 64 MiB of changed pages fit in addition to the normal descriptor payload. Use `statefile --get processes` and `statefile --get fork_bytes` to inspect these counts. The `threads` field counts all live threads across the family.
* The [file tables](src/fork_files.blood) preserve shared descriptions and independent opens. A descendant can reuse a number for another ordinary file, directory, memfd, eventfd, timerfd, signalfd, epoll instance, pipe, private tmpfs FIFO, inotify instance, private PTY endpoint, POSIX queue or supported socket. [File watches](src/saved_inotify.blood) and [named pipes](src/saved_fifo.blood) require the corresponding tmpfs snapshot, including when only a descendant holds them. Each replacement uses the lowest slot available across the family. A high live slot can sit at the file limit. The loader calls `dup3` and closes every temporary slot. It also accepts older images with temporary slots above the live range. These slots count toward the 512-entry limit. Images with replacements use at least `RB65FRK5` or `RB65FZP5`. Each process may close these descriptors independently. A parent and child can hold opposite endpoints at the same number. [Socket queues](src/saved_packets.blood) use each process’s original descriptor and verify socket identity before reading. A second checkpoint can fail if an earlier [peek marked empty records](https://github.com/gregkh/linux/blob/v6.12.113/net/core/datagram.c#L167-L185) in the same queue. The original records remain readable. Each process needs all three standard streams. Other descriptors can have different close-on-exec flags. A family using io_uring needs the same open descriptors in all processes.
* An [epoll set](src/saved_poll.blood) and its targets can be held by different processes. At least one member must retain each target at the number used for registration. The same number can name different watched descriptions in different processes. A [signalfd watch](https://man7.org/linux/man-pages/man2/signalfd.2.html) must have been installed by init. Both its target and epoll set must still be held there. The image cannot identify which process originally installed a shared watch. `statefile --get fork_epoll_targets` counts registrations that reference a replacement. Restore recreates the original descriptor keys so `EPOLL_CTL_MOD` and `EPOLL_CTL_DEL` continue to work.
* The [restore loader](src/resume_tree.blood) recreates each parent-child relationship in guest PID order. It delays each parent's descriptor and filesystem changes until that process has forked all its children. It [restores the changed pages](src/resume_forks.blood) and checks guest PIDs before releasing application code. Tests cover private and shared memory, shared offsets, pipe data and EOF, blocked signals, interrupted child waits and a second compressed checkpoint after restore.

### Memory mappings

* [Sparse capture](src/capture_pages.blood) checks private anonymous mappings of at least 64 KiB with a read-only [PAGEMAP_SCAN](https://man7.org/linux/man-pages/man2/PAGEMAP_SCAN.2const.html). It saves both resident and swapped pages. The supervisor records a bit per process for each populated span. It checks the child’s own mappings when a fork adds private memory, removes a range or changes the heap size. A discarded page overrides inherited data with zeros. An unmapped page stays absent. A changed layout that could include a file-backed page in a scanned range disables this optimization for the family. Scans report at most 2,048 ranges per mapping per process. Partial scans, unavailable scans and other mapping types use ordinary memory reads. Set `--exclude-committed-zero-pages=false` to store the full raw memory payload.
* [Raw restore](src/resume_pages.blood) uses [file extents](https://man7.org/linux/man-pages/man2/lseek.2.html) to preserve holes when the filesystem reports them. [Compressed restore](src/saved_compression.blood) also skips zero pages when building the executable. A full compressed block can reuse a verified zero block only when their encoded bytes match exactly.
* [The ELF loader](src/resume_zero_pages.blood) can use [anonymous zero-fill](https://github.com/gregkh/linux/blob/v6.12.113/fs/binfmt_elf.c#L369-L417) for large gaps in private read-write segments outside the heap, stack, code and data ranges. This can split a mapping in procfs. For isolated gaps it keeps subsequent data file-backed, up to the ELF program header limit. For a [fragmented segment](src/resume_zero_pages.blood) of at least 8 MiB, the supervisor can keep the prefix in the file and copy later data into a zero-filled tail before any threads resume. This path accepts a tail of at least 4 MiB with at least eight data runs occupying at most one quarter of its size. For private regions mapped after startup stack cleanup, the same density limit applies to the entire mapping. Regions of at least 1 MiB can use anonymous memory with a copy of the saved data. Both phases share a limit of 2,048 extent probes and 8 MiB of copied data.
* Private pages are stored in address order. `memory_bytes` counts this part of the image before compression. [The loader](src/saved_mappings.blood) maps up to 71 private regions directly through the sealed ELF. For more regions, the guest also maps from a temporary descriptor for that image. The supervisor checks [mmap](https://man7.org/linux/man-pages/man2/mmap.2.html) arguments, results and cleanup before restoring the saved program counter. An address collision or a denied setup call aborts restore.
* [File reuse](src/saved_inputs.blood) can omit a private read-only or read-execute region of at least 64 KiB on a read-only mount. Compressed images and uncompressed direct-mode images use this optimization. Uncompressed proxy images include the pages to avoid an extra read through FUSE. Capture compares the whole region against the corresponding file range. If any byte differs it keeps the entire private region. For a [fork tree](src/capture_forks.blood), the supervisor also verifies identical file mapping records. It avoids reading the same pages from every child when a [page scan](src/capture_pages.blood) confirms there are no private copies. `reused_bytes` counts the omitted bytes. Keep the original files and mounts available and unchanged throughout restore and execution. Restore checks identity, size, modification time and change time and remaps these ranges privately. This applies to libraries as well as data.
* [Shared views](src/saved_views.blood) preserve overlapping mappings and writes through live descriptors. Writable file-backed views require an open read-write memfd or a regular file on a private layer included in the same checkpoint. The entire page-aligned range must fit in the file. A read-only view of a regular file can be restored by path after the original handle was closed. A temporary read-only handle closes before resume. `shared_bytes` counts each view, including overlaps. Executable shared views and external writable shared mappings are unsupported.
* [Anonymous shared views](src/saved_anonymous.blood) support ordinary `MAP_SHARED | MAP_ANONYMOUS` objects, including Python’s `mmap.mmap(-1, length)`. The image stores only the union of the page ranges still mapped, once per object. The 64 MiB descriptor payload limit includes those bytes. Each object also uses one temporary descriptor slot. Restore maps the ranges on a fresh non-executable memfd, closes the handle and retains sharing across [overlapping aliases](https://man7.org/linux/man-pages/man2/mremap.2.html) and forked children. The mapping name in procfs changes. The backing size ends at the highest mapped byte. Unmapped holes and named anonymous shared mappings are excluded.
* [System V shared memory](src/saved_shm.blood) supports guest IDs 0 through 127 with gaps, keys, permissions, multiple attachments and segments marked for deletion. PID 1 must have created every segment. Each process needs the same complete attachments with at least one read-write view per segment. Additional attachments may use `SHM_RDONLY`. Unattached segments, changed protections, partial views, executable views and huge pages are unsupported. The page-rounded contents count once per segment against the 64 MiB descriptor budget. Use `statefile --get shm_segments` and `statefile --get shm_bytes` for the counts.
* [Restore](src/resume_shm.blood) needs the guest's permission to run [shmget](https://man7.org/linux/man-pages/man2/shmget.2.html), [shmat](https://man7.org/linux/man-pages/man2/shmat.2.html) and, for gaps or removed segments, [shmctl](https://man7.org/linux/man-pages/man2/shmctl.2.html). The new IPC namespace assigns the IDs. The loader aborts on a mismatch. Timestamps, resident accounting, the last operator PID, reservation flags and the next unused ID can differ.

### Open files and events

`--restore-spec-validation=enforce` checks the recorded OCI version and process arguments. `warning` logs a difference without printing argument values. `ignore` skips those comparisons. The saved program resumes with its original arguments in all modes. The remaining process checks and [filesystem and device checks](src/restore_policy.blood) stay mandatory. These cover root read-only state and propagation, ordered mounts with their destinations, types, options and synthetic sysfs selection, masked and read-only paths, device nodes and access rights. Host source paths may move. Open descriptors still need compatible inputs. Older images without this metadata retain their original checks. Query the new fields with `statefile --get=oci_version`, `--get=root_readonly`, `--get=mount_count` or `--get=device_access`.

`statefile --get=oci_seccomp` reports whether the image contains a profile. Use `--get=seccomp_rules` for its rule count and `--get=signal_unkillable_policy` for the PID 1 setting. Restore requires the saved signal policy and a matching parsed OCI profile when one was recorded. It compiles the filter from the new bundle. Images without a profile, including older images, use the restore bundle’s policy. `--oci-seccomp=false` rejects bundles with a profile. The runtime always installs its base filter.

Restore takes new standard descriptors. [File restoration](src/saved_files.blood) uses [kcmp](https://man7.org/linux/man-pages/man2/kcmp.2.html) to identify shared open descriptions. Duplicates retain a common offset and individual close-on-exec bits. Capture groups possible aliases by device and inode. For named regular files it compares only opens at the same offset. It searches each group using the kernel’s ordering of open descriptions. Independent opens of one memfd share its data even at different offsets. Keep outside users of these descriptions idle during capture. An event counter has its own ID. Capture confirms a repeated ID with the same kernel comparison. The [loader](src/resume_entry.blood) can batch consecutive close-on-exec flags. With an OCI seccomp policy it uses individual `fcntl` calls, including when the setup code spans multiple pages.

Recreating independent memfd opens and restricted access modes requires the guest’s [procfs descriptor directory](https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html). If the first open is write-only and the file has content, the supervisor must be able to open it for reading. If a permission change prevents an independent sparse scan, capture can use positional reads on an existing reader for up to 1 GiB across the image. Capture fails when the nonzero pages cannot account for all allocated blocks, including allocated pages filled with zeros.

| Descriptor | Saved behavior and limits |
| --- | --- |
| Regular files, directories and `O_PATH` | Reopens guest paths after the root switch and privilege drop. Stable files must retain device, inode, size and modification time. Writable binds continue to affect their host files. A path handle stays path-only. A directory position must be zero on a recreated or proxied mount. |
| [Private layers](src/saved_layers.blood) | Include the owning tmpfs or overlay in the same checkpoint. The process image also stores open regular file bytes to verify the restored archive before accepting new inode numbers. |
| [Advisory locks](src/saved_locks.blood) | Up to 256 shared or exclusive [whole file locks](https://man7.org/linux/man-pages/man2/flock.2.html) and [POSIX or OFD byte range locks](https://man7.org/linux/man-pages/man2/fcntl_locking.2.html) on memfds and regular files in a captured private tmpfs. Includes ranges extending to EOF. Blocked `flock`, `F_SETLKW` and `F_OFD_SETLKW` calls retry when a corresponding lock on that private file is in the image. Queue order can change. `statefile --get file_locks` counts held locks once per owner. |
| [Anonymous memory files](src/saved_memory.blood) | Stores each memfd once with its name, data, mode, modification time and seals. [Separate opens](https://man7.org/linux/man-pages/man2/open.2.html) retain independent offsets, status flags, locks and read, write or read-write access. Up to 1 GiB per file. Sparse files of at least 1 MiB can store just the [data ranges](https://man7.org/linux/man-pages/man2/lseek.2.html), with up to 4,096 ranges across the image. Only stored bytes count toward the 64 MiB descriptor budget. `statefile --get memfd_reopens` counts additional independent opens. |
| [Fixed buffers](src/uring_buffers.blood) | Checkpoint saves each ring’s table independently. `io_buffer_slots` counts slots including holes. `io_clone_disabled` counts rings that can no longer clone buffers because they were created outside the restored address space. |
| [Buffer selection](src/uring_provided.blood) | Saves remaining ranges in order, empty groups and each [application buffer ring](src/uring_buffer_ring.blood) with its consumer head. Application rings require the original process and readable, writable mappings. The `statefile` keys `io_buffer_groups`, `io_provided_buffers` and `io_buffer_rings` count all groups, remaining legacy buffers and application rings respectively. |
| [Registered ring indices](src/saved_ring_indices.blood) | Requires `--iouring` with systrap or ptrace. Each [registered ring](https://github.com/torvalds/linux/blob/v6.12/io_uring/tctx.c#L231-L325) still needs a matching open descriptor at checkpoint time. Each thread or forked process gets its own index bindings. `statefile` reports `io_ring_indices`. |
| [Single-issuer rings](tests/ring_issuer.py) | Requires `--iouring` with systrap or ptrace. Preserves the submitting thread, unbound disabled rings and rings whose issuer exited. `statefile` reports `io_single_issuer_rings`. |
| [io_uring](src/saved_uring.blood) | The queue backing file may be duplicated but cannot have independent opens. Preserves pending submissions, unread completions, counters, mapped data, registered files and buffer ranges with their tags, the automatic slot range and allocation hint, eventfd registrations, one-shot and multishot polls, the wait clock, linked timeouts, absolute deadlines and relative timers including remaining repeats. Absolute timers keep running while the application is stopped. Use `--iouring` on both launch and restore. Each registered open description needs a matching open guest descriptor. Include the matching filesystem for fixed files on private tmpfs. Buffer ranges must remain readable and writable in the original process. A live waiter blocks capture. An image with pending multishot reads requires R167 support and retained descriptors. Inspect the count with `statefile --get=io_multishot_reads`. |
| [Process descriptors](src/saved_pidfd.blood) | Supports `pidfd_open(1, flags)` with `PIDFD_THREAD`, `PIDFD_NONBLOCK`, both or neither. Restore opens the new guest’s PID 1. Preserves duplicates, independent opens, epoll watches and per-process descriptor flags. `statefile --get init_pidfds` counts independent open descriptions. Checkpoint refuses descriptors for other tasks, including workers and exited children. |
| [Proc directories](src/saved_proc.blood) | Handles to the [directory index](src/proc_listing.blood), including duplicates and child-specific opens. A partially read directory requires the [same names, types, ordering and offsets](src/proc_positions.blood) on the new mount. Rewind before checkpoint to permit changes in the listing. Restore still requires that each directory is visible under the new OCI policy. `proc_directories` counts independent descriptions. `proc_positions` counts directories with saved positions. |
| [Proc root](src/saved_proc_root.blood) | The loader reopens `/proc` on the guest’s PID-only mount and restores independent positions, duplicates and `O_PATH` handles. A partially read [synthetic listing](#proc-directory-listings) requires the same visible prefix and ordering. `proc_roots` counts open descriptions, `proc_stubs` counts overrides and `proc_listings` shows whether root listings were enabled. |
| [POSIX message queues](src/saved_mqueue.blood) | Named queues, including those with no open descriptor, and unlinked queues with live descriptors. Up to 512 queues and 64 MiB of total message capacity. Use single-component UTF-8 names and open handles with `mq_open`. The loader preserves modes, dimensions, status flags, independent opens, metadata-only handles, duplicates, queue name reuse and epoll interests. Explicit `O_CLOEXEC` in a queue’s status flags prevents capture because it obscures the per-slot flag in procfs. The default close-on-exec behavior of `mq_open` remains supported. On traced private standalone queues, `R179` can save [pending messages](src/saved_queue_payloads.blood), including zero-length messages and priority ties. The [Blood message store](src/queue_store.blood) keeps up to 128 messages per queue, 512 messages and 128 KiB in total. Linux maintains readiness and quota accounting. Capture requires a complete private history matching the live count. Passing a queue through `SCM_RIGHTS` or losing history to the storage limit prevents capture while untracked messages remain. Read the total pending count with `statefile --get=posix_messages`. `R175` preserves eligible [one-shot notifications](src/saved_mqueue_notify.blood) on tracked private queues. The owner must hold a matching descriptor when captured and restored. An active registration in an additional PID namespace prevents capture. Read the queue count with `statefile --get=posix_queues`. |
| [Namespace descriptors](src/saved_namespace.blood) | Read-only and `O_PATH` handles to the guest init’s mount, UTS, IPC, user, PID, network, time and cgroup namespaces. Restore needs `/proc/self/ns` in the guest. Preserves independent opens, duplicate handles and per-process close-on-exec flags. Restored handles refer to the new guest’s namespaces. Their inode numbers can change. `statefile --get namespace_files` counts open descriptions across all processes. |
| [Standard character devices](src/saved_devices.blood) | Saves open descriptions for `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random` and `/dev/urandom`, including permitted aliases, duplicates and distinct parent and child descriptor tables. Restore reopens the validated device in the guest root. Random devices draw fresh bytes. No RNG state or controlling terminal is saved here. Uses `R169`. Inspect `statefile --get=device_descriptors` for the number of open descriptions. |
| [Private pseudoterminals](src/saved_pty.blood) | Both ends must be open for reading and writing on the guest’s own `/dev/pts`. Supports idle raw and cbreak pairs with indices 0 through 127, including gaps. Different processes can hold opposite ends or their own pairs. Restores terminal settings, window size, packet mode, the slave lock, independent slave opens and per-descriptor close-on-exec flags. Earlier images can report close-on-exec on every duplicate of a peer opened by ioctl. The `pty_pairs` key counts masters. `cbreak_pairs` counts the subset with cbreak settings such as CR/LF conversion, software flow control or signal keys. Excludes controlling terminals, canonical input, echo, stopped output, pending packet notifications, column-dependent output conversion and queued data. The current output column is lost if the application enables column-dependent conversion later. |
| [Pipes and event counters](src/saved_streams.blood) | Copies queued stream data with [tee](https://man7.org/linux/man-pages/man2/tee.2.html) without draining it. Accepts an internal pair or a closed peer, up to 1 MiB per pipe. `statefile --get=pipe_modes` counts independent endpoints whose mode differs from `0600`, including `0000`. Preserves eventfd counters and semaphore mode. A blocked `write` or `writev` can resume on a blocking pipe with both ends in the saved tree or on a saved eventfd. A partial transfer keeps its original byte count. `splice` without offsets and `tee` can resume between two distinct internal blocking pipes. |
| [Named FIFOs](src/saved_fifo.blood) | Include the private tmpfs in the filesystem image. Each FIFO must have both read and write access in the saved process tree, including through a single read-write open. Supports multiple independent opens, hard links, aliases, queued bytes up to the pipe capacity of 1 MiB or less, blocking mode, epoll, native AIO polls and io_uring polls. Restore requires permission to reopen each handle. Seeding a queue can change its modification time. The `fifos` key counts distinct FIFO inodes. |
| [Unix stream socket pairs](src/saved_socket.blood) | Both unnamed ends must be open in the checkpointed process tree and must identify PID 1 as their creator. Preserves half-closes and up to 256 KiB queued per direction. `unix_queue_bytes` counts the payload across all Unix sockets once. `unix_largest_queue` and `unix_max_packets` include data sent to multiple receivers by the same named sender. Requires [Unix socket diagnostics](https://man7.org/linux/man-pages/man7/sock_diag.7.html). Excludes queued descriptor transfers, urgent data and external peers. |
| [Unix socket options](src/saved_unix_options.blood) | Preserves send and receive timeouts, `SO_RCVLOWAT`, `SO_REUSEADDR`, `SO_KEEPALIVE` and `SO_LINGER`, including the stored interval after disabling linger. An open, idle pair can also keep `SO_PASSCRED` on either end. `unix_pair_passcred` counts receivers. Enable it only with empty queues in both directions when checkpointing. The `unix_options` key counts endpoints with these changes or a changed buffer size on a socket pair. The separate buffer settings on named and unbound endpoints do not affect this count. |
| [Unix datagram and sequenced-packet pairs](src/saved_packets.blood) | Preserves message order, boundaries and shutdown in either direction. `packet_shutdown` counts affected endpoints, including accepted sequenced-packet connections. Each receive queue can have up to 256 messages and 256 KiB of payload. The same restrictions on credentials, options and ancillary data apply. See [queue validation](SECURITY.md#process-restore) for a limitation on repeated snapshots of empty messages. |
| [Unbound and abstract Unix sockets](src/saved_unix.blood) | Accepts stream, datagram and sequenced-packet sockets. Preserves exact abstract name bytes, buffer sizes, idle `SO_PASSCRED`, descriptor flags, epoll watches, shutdown and listen backlogs. `unix_shutdown` counts affected endpoints outside established pairs. PID 1 must have opened the listener. `accept` can resume on restore. `statefile` reports `unix_endpoints` and `unix_listeners`. |
| [Named Unix datagrams](src/saved_unix_queue.blood) | Saves connected destinations and packets from named senders in the same process tree. Abstract names and private tmpfs names can be used together. A filesystem destination must be writable by its owner. Up to 256 messages and 256 KiB of payload per sender and per receiver. Restores shutdown after replay. Excludes queued credentials and file descriptors. `unix_datagrams` counts the saved packets. |
| [Filesystem Unix sockets](src/saved_unix_node.blood) | Sockets at absolute UTF-8 paths of up to 107 bytes on a private tmpfs. Include that mount with `--fs-checkpoint-paths` and supply the same directory to `--fs-restore-image-path`. The version 2 filesystem manifest names each socket omitted from the tar. The guest binds each name with its saved mode. Hard links, replaced or unlinked names, and symlink traversal are excluded. `unix_paths` counts bound paths. |
| [Accepted Unix connections](src/saved_unix_connections.blood) | Streams and sequenced packets with an accepted socket and a matching abstract or private tmpfs listener in the image. [Clients](src/saved_unix_client.blood) may be unnamed or bound to their own abstract or private tmpfs name. Both ends must report PID 1 as the peer. The anonymous pair limits on queues, options and shutdown apply. The listener must have `SO_PASSCRED` disabled. A filesystem listener must be writable by its owner. `unix_connections` counts accepted pairs and `unix_clients` counts the clients with names. |
| [Pending Unix accepts](src/saved_unix_pending.blood) | Capture requires systrap or ptrace and no thread, fork or extra exec job since launch. Preserves up to 64 connections per stream or sequenced-packet listener in accept order, including bound clients. Preserves listener and client shutdown. No data or `SO_PASSCRED` on waiting connections. The listener must have `SO_PASSCRED` disabled. `statefile` reports `unix_pending`. |
| [Device monitors](src/netlink_uevent.blood) | Requires `--netlink-uevent` at capture and restore. Sandbox networking also requires `--allow-connected-on-save` at both ends. Captures group memberships, credential reporting and queued acknowledgments. `statefile` reports `uevent_sockets` and `uevent_packets`. |
| [Read-only route sockets](src/saved_routes.blood) | Requires `--netlink-route` at capture and restore. Sandbox networking also requires `--allow-connected-on-save` at both ends. A saved sandbox route socket (`R170`) requires matching interface indices, IPv6 availability, loopback prefix, queue count and TUN header mode. Preserves guest port IDs, unbound sockets, aliases, group membership, connected state, strict checking, acknowledgment options, buffer sizes, receive timeouts and up to 256 queued replies totalling 256 KiB per reader, subject to available socket buffer space. `statefile` reports `route_sockets` and `route_packets`. Finish outstanding supervisor receives first. Shutdown and changes to other socket options can prevent capture. |
| [Socket diagnostics](src/socket_diagnostics.blood) | Requires `--netlink-diag` at capture and restore. Sandbox networking also requires `--allow-connected-on-save` at both ends. Same queue and transport limits as route sockets. Each protocol has independent ports. `statefile` reports `diag_sockets` and `diag_packets`. Previously queued replies retain the original socket inode numbers. |
| [Loopback socket restore](src/resume_virtual_udp.blood) | Standalone `--network=none` restores without OCI hooks or io_uring can resume with the same Blood transports used by fresh sockets. The loader validates port permissions and queued data before installing private readiness descriptors and [rebuilding streams](src/resume_virtual_tcp.blood). Oversized UDP tables or queues retain Linux networking. TCP alone stays on Linux for more than 256 sockets including pending accepts, backlogs above 256, abortive linger, unsupported epoll watches on idle sockets or guest Landlock ABI 4 or later. |
| [Sandbox network checkpoints](src/saved_inet.blood) | For `--network=sandbox`, pass `--allow-connected-on-save` before `run` or `create` and again before `restore`. The relay starts fresh. Eligible standalone sandboxes restore their [local endpoints](src/resume_virtual_udp.blood) on the socket relay without a TUN device. Images requiring Linux TCP or UDP restore both protocols on the packet link. Checkpoints can contain unbound sockets and TCP or UDP sockets bound to `127.0.0.1` or `::1`. Live peers and pending connections must be local. With `--allow-live-tcp-migration=false` at launch or save, established TCP streams on the private link can be saved as disconnected sockets. The destination needs no access to the source peer. Wildcard bindings with a port, idle sockets bound to the private link, external UDP peers and multicast state are rejected. Virtual datagram sockets that used the relay or a published port must close before save. `--network=host` cannot save or restore Internet sockets. |
| [Idle IPv4 and IPv6 endpoints](src/saved_inet.blood) | Unbound TCP and UDP sockets, bound TCP sockets before listen or connect, TCP listeners with an empty accept queue and bound UDP sockets. `statefile --get idle_inet` counts unbound sockets and bound TCP sockets before listen or connect. `--network=none` supports loopback and wildcard addresses with a bound port, the listen backlog, reuse-address, keepalive, TCP no-delay and IPv6-only settings. |
| [Internet socket options](src/saved_inet_options.blood) | Preserves send and receive timeouts, buffer sizes, TCP keepalive idle time, interval and count, SYN retry count, TCP user timeout, `SO_RCVLOWAT`, `TCP_CORK`, `TCP_NOTSENT_LOWAT`, `TCP_INQ`, `SO_LINGER`, `TCP_LINGER2` and `TCP_DEFER_ACCEPT`. `inet_linger` counts sockets with linger enabled or a retained nonzero interval. `tcp_timer_overrides` counts endpoints with a changed orphan timeout or accept delay. The loader restores deferred acceptance after rebuilding the pending queue. Connections still waiting for a handshake are unsupported. `tcp_output_settings` counts sockets with a cork or nonzero threshold. `tcp_input_hints` counts sockets with the queue hint enabled. `inet_low_water_marks` counts sockets with nondefault receive thresholds. TCP thresholds must fit in half the receive buffer. The `tuned_sockets` key counts endpoints with any of these changes from a new socket, excluding connected TCP buffer sizes already saved with the stream. Buffer values must be reproducible on the restore host and at most 16 MiB each. An explicit setting equal to a default is indistinguishable from that default. Timer intervals restart. |
| [UDP settings and packet metadata](src/saved_udp_options.blood) | Stores IPv4 packet information, TTL and TOS receive options and IPv6 packet information, hop limit and traffic class receive options. `IP_RECVORIGDSTADDR` and `IPV6_RECVORIGDSTADDR` work for same-family UDP sockets in `--network=none`, including io_uring receives. `udp_original_destinations` counts sockets reporting these addresses. Also stores outbound TTL, hop limit and traffic class settings. When enabled at capture, queued datagrams retain their individual hop limits and traffic classes and must have reproducible loopback packet information. `statefile --get udp_options` counts sockets with these settings, including `IP_RECVERR` and `IPV6_RECVERR`. `statefile --get udp_error_options` counts sockets with either error reporting option enabled. Private sockets can save local `ECONNREFUSED` and the associated error queue. A pending error or nonempty error queue on a Linux socket prevents capture. |
| [UDP multicast memberships](src/multicast.blood) | Empty UDP receive queues on joined sockets. The supervisor tracks up to 64 groups per socket, 4,096 joins in total and 4,096 sockets using index-only IPv4 output. Closing a socket without dropping memberships can leave entries until the supervisor exits. If the log overflows, UDP checkpoints fail. `statefile --get multicast_memberships` counts the saved joins. `multicast_settings` counts sockets with nondefault controls. |
| [Shared ports](src/saved_reuse_port.blood) | `statefile --get reuse_port` counts Internet sockets with [SO_REUSEPORT](https://man7.org/linux/man-pages/man7/socket.7.html) enabled. A group of TCP listeners or unconnected UDP sockets must agree on address family, wildcard binding and IPv6-only mode. At most one member can have a pending accept or queued datagrams. Restore binds this member first. Linux can choose a different receiver for future connections or messages. |
| [Loopback UDP traffic](src/saved_udp.blood) | Saves connected peers and up to 256 datagrams totalling 256 KiB per socket in an isolated namespace. The `udp_queue_bytes` and `udp_largest_queue` fields report total and largest payloads. `udp_max_datagrams` reports the largest count on one socket. Each peer must be present in the checkpoint. Every queued packet needs a unique sender for its address family and source port. The receiver can also be the sender. `statefile --get self_udp` counts sockets that connect to themselves or have their own packets queued. Preserves source ports, ordering and empty messages, even after `MSG_PEEK` on an empty head packet. [Blood queues](src/saved_virtual_udp.blood) support repeated captures without changing the live queue. Repeating a Linux queue capture can fail if there are empty packets after the head. Excludes dropped packets and ambiguous [queue accounting](SECURITY.md#process-restore). Inspect the message count with `statefile --get udp_datagrams`. |
| [UDP shutdown](src/saved_udp_shutdown.blood) | Preserves `SHUT_RD`, `SHUT_WR` and `SHUT_RDWR`, including after Linux returns `ENOTCONN`. Restore enqueues packets before applying shutdown. Bound sockets require local UDP diagnostics. Unbound sockets rely on [shutdown observations](src/shutdown_watch.blood) for write-only shutdowns. `statefile --get udp_shutdown` counts affected sockets once across aliases. |
| [TCP IP options](src/saved_tcp_ip.blood) | Preserves IPv4 TTL and type of service, IPv6 hop limit and traffic class, and both families’ packet information, hop and traffic class reporting switches. A dual-stack socket can have different values for each family. `tcp_ip_settings` counts affected open descriptions. The saved state excludes extended error queues and per-packet history. |
| [Stream peek offsets](src/stream_peek.blood) | In `--network=none`, Unix streams and connected IPv4 and IPv6 TCP sockets support `SO_PEEK_OFF`. `stream_peek_offsets` counts distinct descriptions with offsets other than −1. A normal read reduces a positive offset. Checkpoint capture reads the whole stream from the head and restores the saved position on the source. TCP listeners and packet sockets cannot set this option. |
| [Loopback binding](src/inet_control.blood) | In `--network=none`, IPv4 and IPv6 TCP and UDP sockets support `SO_BINDTODEVICE` with `lo`. An empty name leaves an unbound socket unchanged. The first binding is permanent. `loopback_bindings` counts distinct bound endpoints in a checkpoint. `late_loopback_bindings` counts listeners that acquired the binding after their queued TCP connection was established. The eventual accept retains the earlier binding and later connections inherit the current one. |
| [TCP receive options](src/saved_inet_options.blood) | In `--network=none`, `SO_OOBINLINE` selects inline urgent data. `tcp_oob_inline` counts enabled endpoints. Pending urgent data prevents capture. Once a guest sets `TCP_WINDOW_CLAMP`, the runtime saves the effective nonzero values across TCP sockets, including inherited settings. `tcp_window_clamps` counts these sockets. Restore installs the limits after queue replay and buffer sizing. |
| [TCP congestion control](src/tcp_congestion.blood) | In `--network=none`, a guest can select Reno or reselect Cubic when it is the network default. `tcp_reno` counts Reno overrides. Restore starts a new congestion window. The destination must have the same defaults. |
| [TCP handshake settings](src/tcp_segments.blood) | Saves `TCP_MAXSEG` and disabled `TCP_QUICKACK` on idle sockets and listeners in `--network=none`. These settings apply before recreating pending accepts. `tcp_handshake_settings` counts affected open descriptions. An explicit 536-byte limit can [read back like the default](https://github.com/gregkh/linux/blob/v6.12.113/net/ipv4/tcp.c#L4104-L4110). The supervisor tracks up to 4,096 sockets with that limit by socket cookie. Closed sockets can use slots until exit. An incomplete log prevents capture when the setting is ambiguous. |
| [Pending TCP accepts](src/saved_tcp_pending.blood) | An isolated loopback listener can have one waiting client alongside already accepted connections. Both the listener and client must be in the image. The client may have used `SHUT_RD`, `SHUT_WR` or `SHUT_RDWR`. A write shutdown leaves EOF for the future accepted socket. `tcp_pending_shutdown` counts waiting clients with a shutdown. No application data may be queued on this connection. The server receives it through an ordinary `accept` after restore. The queued endpoint inherits the listener’s restored options. Keep those options stable across the connection and checkpoint. Inspect the count with `statefile --get tcp_pending`. |
| [Discarding live TCP](src/tcp_disconnect.blood) | Use `--allow-live-tcp-migration=false` before `run`, `create`, `checkpoint` or `restore`. In an eligible image, connected endpoints become unbound TCP sockets. This drops their queued data, peer addresses, peek offsets, negotiated buffer sizes and pending connections. It preserves file descriptor numbers, aliases, listeners, UDP queues and unrelated data. A fresh connection can use the same socket. This differs from a TCP reset with a pending socket error. Pending multishot TCP reads block this conversion. `--net-disconnect-ok=false` rejects a save or restore that would drop a live or pending TCP connection. `--leave-running` preserves the live source. A restore-only override leaves the image unchanged. |
| [Connected TCP pairs](src/saved_tcp.blood) | Both sockets must belong to a connection inside the checkpointed process tree on 127.0.0.1 or ::1 in either supported private network mode. [Userspace TCP capture](src/saved_virtual_tcp.blood) matches both peer cookies and the socket tuple before saving to the same image format. After loader validation, eligible private networks resume on paired queues. Preserves local and peer ports, up to 256 KiB unread in each direction, selected socket options and listener associations. One endpoint can have sent a FIN. Either or both can have used `SHUT_RD` and one end can have used `SHUT_RDWR`. The `tcp_queue_bytes` and `tcp_largest_queue` keys report total and maximum unread bytes. Restore retries short writes within 250 ms per direction and checks the exact receive length before applying shutdown. `statefile --get tcp_read_shutdown` counts local read closures distinguishable from a received FIN. Restore reconnects the endpoints, so sequence numbers, congestion state, negotiated MSS and [transient quick ACK mode](https://man7.org/linux/man-pages/man7/tcp.7.html) may change. Excludes connections where both ends have sent a FIN, urgent data, in-flight writes, external peers and ambiguous port sharing. Use `statefile --get tcp_connections` to count connections including pending accepts. `tcp_shared_clients` counts the clients that must [share a local port](src/saved_tcp_ports.blood) during reconnect. Each such connection must have a different destination port within its address family. |
| [Timers](src/saved_timer.blood) and [signal descriptors](src/saved_poll.blood) | Realtime, monotonic and boottime timerfds keep their interval and unread ticks. Relative durations resume at restore. Absolute deadlines use the guest clock and count elapsed periods during storage. `statefile --get absolute_timerfds` counts them. Signalfds keep their signal masks. |
| [Inotify](src/saved_inotify.blood) | Each instance needs an empty queue. Supports 0 to 128 active watches per instance, at most 256 per image. `inotify_empty` counts independent instances with no watches. Targets must be regular files or directories on an included private tmpfs. If the guest closed a target, the [inode search](src/saved_watch_inputs.blood) finds it and adds a temporary descriptor to the image. `inotify_inputs` counts those descriptors. Keeping the target open with `O_PATH` avoids the search. Supports changes, writes, renames, creation and deletion, including one-shot and exclude-unlinked flags. Read, open and close-without-write watches prevent capture. Restore needs guest procfs. Existing watch numbers survive gaps. Future allocations can differ if the highest watch was removed. Inspect `statefile --get inotify_watches`. |
| [Epoll](src/saved_poll.blood) | Level-triggered and armed one-shot watches on the above pipes, raw PTYs, sockets, counters, timers, inotify and signal descriptors and epoll sets. Supports up to five nested sets, 511 registrations per set and 16,384 total, subject to the metadata limit. `epoll_watches` counts registrations and `epoll_max_watches` gives the largest set size. Keeps 64-bit tags and verifies that each descriptor still denotes its original open description. Delivery order can change. |

[Edge-triggered events and disabled one-shot watches](https://man7.org/linux/man-pages/man7/epoll.7.html) support pipes, private FIFOs, sockets, event counters, raw PTYs, inotify, timerfds, signal descriptors and nested sets. A set can have several ready edges if the application has already received all of them. A pending edge needs a single ready target. An edge on a [nested set](src/saved_epoll_sources.blood) supports disarmed timers, expired one-shot timers and armed timers with no unread ticks. The supervisor rechecks descendant timer readiness before accepting the sample. The loader installs all watches before arming timers that had no unread ticks, so an elapsed absolute deadline can wake the outer set. For a nested set with live signal watches, every other active watch below it must be idle. The supervisor checks those descriptors individually and follows signal masks through duplicate descriptors and nested sets. A periodic timer with unread ticks prevents sampling. An edge on a [signal descriptor](src/saved_signal_edges.blood) requires no matching pending signal anywhere in the image. A ready edge alongside a live signal descriptor or unstable nested set, or on a periodic timerfd with unread ticks, prevents capture. A disabled one-shot needs a target able to generate an event during restore. The loader can recreate disabled watches even after the application drained a timer, signal, inotify event or nested set. Anonymous pipes also support disabled watches on an empty reader or a full writer, including through duplicate descriptors. An armed registration with both flags behaves as a one-shot watch.

[Absolute timerfd capture](src/saved_timer.blood) estimates a deadline from the two clock readings around `timerfd_gettime`. It retries samples spanning more than 1 ms. Restore on the same boot with the same time namespace offsets. Near an expiration the estimate can change which side of the deadline a read observes. A clock jump can affect a realtime timer. Clock-change cancellation (`TFD_TIMER_CANCEL_ON_SET`) prevents capture. Very short periodic timers can expire during restoration of unread ticks and prevent restore.

The [checkpoint handler](src/context.blood) can restart a [blocked read-only open](https://man7.org/linux/man-pages/man7/signal.7.html) through `open`, `openat` or `openat2`. For `openat2`, the entire 24–4096 byte `open_how` must be in one readable, private, non-executable anonymous mapping when stopped. Extra bytes must be zero. The resumed thread repeats the syscall under the guest's filesystem policy. The path must still exist after restore. For a named FIFO in tmpfs, include that mount in the filesystem checkpoint. Write, create, truncate and unsupported resolution flags at this restart boundary prevent a save.

[Integration tests](tests/integration.py) cover repeated snapshots, restartable reads, vectored reads, socket accepts, UDP receives, untimed `recvmmsg` waiting for the first message, timer waits and [relative sleeps with a remainder buffer](https://man7.org/linux/man-pages/man2/clock_nanosleep.2.html).

A checkpoint of a wait with a temporary signal mask saves the original mask for return to userspace. For `rt_sigsuspend`, `pselect6`, `ppoll`, `epoll_pwait` and `epoll_pwait2`, Blood compares the selector that a restart would read against the stopped thread’s active mask. Capture fails if the effective selector changed or cannot be verified.

[Interrupted waits](src/context.blood) can resume in `select`, `pselect6` and `ppoll` with the remaining interval, in indefinite `poll`, `epoll_wait`, `epoll_pwait` and `epoll_pwait2`, and in `pause`, `rt_sigsuspend` and [rt_sigtimedwait](https://github.com/gregkh/linux/blob/v6.12.113/kernel/signal.c#L3467-L3479) with a null timeout. The guest recovers its original signal mask after a temporary mask expires. A timed `poll` blocks checkpoint because Linux keeps the remaining interval inside the kernel. A timed epoll or signal wait may return EINTR to the program.

For a blocked [mq_timedreceive](https://man7.org/linux/man-pages/man3/mq_receive.3.html), the [restart check](src/context.blood) requires a saved, readable POSIX queue with blocking enabled and the [Linux restart result](https://github.com/torvalds/linux/blob/v6.12/ipc/mqueue.c#L677-L710). The thread repeats the receive with its original absolute realtime deadline. A deadline that passed during downtime can produce `ETIMEDOUT` on an empty queue.

The [synchronization filter](src/synchronization_filter.blood) checks the operation on each futex call. Ordinary waits and wakes take the shortest path. For vector waits it accepts 1 to 128 entries and checks the clock only when a timeout is present. [ABI tests](tests/thread_abi.py) exercise private and shared keys, the ignored high argument bits, and timeout error ordering. Linux owns the queues, including wakeups on thread exit and priority inheritance.

For regular traced workloads, the [registration table](src/application_registration.blood) keeps each thread’s confirmed robust futex list head. Blood handles repeated registrations and queries for PID zero or the calling thread’s explicit guest TID. A worker cannot use the group leader’s PID to read a different thread’s list. A changed address goes to Linux for owner death recovery and is recorded only after a successful return stop. An unknown head needs a live query. A new thread and a replacement executable start without the old record. Restore seeds each entry from the verified thread image. The [thread test](tests/robust_threads.c) checks raw fork, exec, two different thread heads and recovery of a robust mutex held by an exiting worker.

On traced platforms Blood [tracks memory barrier registrations](src/application_barriers.blood) by address space. It answers `MEMBARRIER_CMD_QUERY` from a startup probe and remembers successful registrations until exec. A repeated registration can complete in Blood. A private expedited barrier can also finish there when the stopped thread is the sole user of that address space. Linux handles shared barriers, core synchronization and restartable sequence interrupts. [Tests](tests/application_barriers.py) cover sharing, fork, exec and an OCI rule that denies the interface.

The [R183 image](src/saved_barriers.blood) records each process’s `membarrier` registrations. The loader registers each process after its children exist. This keeps a later parent registration out of earlier children. A fork racing with registration can leave the child’s mask uncertain. Checkpoint then requires a successful `MEMBARRIER_CMD_GET_REGISTRATIONS` from the sole remaining user of the address space or confirmation of the missing registrations. Restoration requires a traced backend.

The [R184 image](src/saved_virtual_tcp.blood) records `SO_TIMESTAMP` separately for a pending connection when the setting was enabled at handshake. Older images keep the previous behavior of a disabled setting on the queued peer. A disconnected restore discards the queued peer while preserving the listener’s current setting. An [R186 image](src/saved_virtual_tcp.blood) preserves a queued TCP receive time with the unread bytes. It also stores the extended receive selectors for live sockets and pending handshakes. Disconnecting drops the unread data, its timestamp and any pending connections.

When a restored TCP socket needs Linux readiness handling, a tracked sandbox can keep UDP on its independent Blood transport alongside the packet interface. The [disconnect test](tests/integration.py) checks both IP families, the pending datagram and its receive timestamp for live and disconnected TCP restores.

The [clear-child-tid registration](src/application_installs.blood) belongs to a single thread. Blood remembers the scalar address from clone, verified restore or a successful traced `set_tid_address` call. It answers `PR_GET_TID_ADDRESS` and returns the thread’s namespace TID on repeated registrations, including a null address. Linux still performs changed registrations and the exit futex wake that lets another thread join. Exec and TID reuse retire both the address and any pending change.

The [thread image](src/saved_thread.blood) includes the [robust futex list head](https://man7.org/linux/man-pages/man2/get_robust_list.2.html), [clear-child-tid address](https://man7.org/linux/man-pages/man2/set_tid_address.2.html) and [restartable sequence registration](https://github.com/torvalds/linux/blob/v6.12/kernel/rseq.c#L342-L409). These addresses must refer to private writable data. The restartable sequence area must be idle and no larger than a page.

On systrap and ptrace, [signal registrations](src/application_installs.blood) run synchronously in the calling thread. A signal arriving during an `rt_sigaction` or `sigaltstack` update can no longer interrupt a supervisor notification for that call. For checkpoint, Blood samples the input before Linux can overwrite an overlapping output buffer and records it only after a successful syscall exit. An input fault with no output requested leaves the previous entry intact. A fault while returning the old value can follow a successful change, so Blood discards the uncertain entry. Keep the input stable until the syscall returns.

[Signal handler restore](src/resume_registration.blood) supports x86-64 [sigaction](https://man7.org/linux/man-pages/man2/sigaction.2.html) with a restorer, a signal mask and standard flags. Any thread can have an [alternate stack](https://man7.org/linux/man-pages/man2/sigaltstack.2.html) with zero flags or SS_AUTODISARM. The stack must be idle, readable, writable and non-executable. Checkpoint between signal deliveries, after each process's main thread has finished configuring its handlers. Changes by other threads, concurrent updates and failed registrations can invalidate the [observed state](SECURITY.md#process-restore). Use `statefile --get signal_handlers` to count caught signals and `statefile --get signal_stacks` to count enabled alternate stacks across the thread group.

Independently launched exec tasks, other socket types, guest Landlock restrictions, hooks, external consoles, active signal handlers, signals from other processes, locks on other filesystems and multi-container sandboxes are unsupported. The loader does not recreate arbitrary kernel registrations, CPU timers, realtime scheduling or the original executable link. This implementation cannot detect every incompatible workload.

## Remaining compatibility and security gaps

See the [command and OCI field matrix](COMPATIBILITY.md) for individual behaviors. The [syscall inventory](SECURITY.md#how-much-runs-in-linux) counts initial filter decisions. Even after a notification, Blood can resume a call under the original task’s credentials.

### Regular workloads

| Area | What Blood owns | What still depends on Linux |
| --- | --- | --- |
| [Files](#ordinary-file-operations) | Path lookup, bounded tables of pinned descriptions, aliases, private slot flags and selected transfers | Task-facing descriptors, terminals, transfers outside the VFS limits, file mappings, blocking locks and persistent writeback |
| [Credentials and IPC](SECURITY.md#docker-credentials) | Verified Docker identity records, private message and semaphore state, shared memory keys and limits, POSIX queue waits, priority and delivery | Actual changes of identity, group-based access, shared memory attachments, POSIX queue backing and readiness |
| [Networking](#networking) | Eligible private TCP, UDP and ping sockets, readiness, local delivery and outbound relay policy | The relay’s external sockets, Docker bridge sockets and the optional packet transport |
| [Processes](#process-creation) | Task identities, selected signal, clock and wait operations, and exit observations | Process creation, scheduling, memory, terminal control, final signal delivery and reaping |

On regular workloads the [network record aliases](src/proc_alias.blood) use the same allowlist as `/proc/net`. A mask on an individual record or an ancestor of that record applies across the canonical and process paths. On kernels that refuse a mask mount on an ephemeral record, [setup covers its process network directory](SECURITY.md) and the virtual records remain available.

The [comparison probes](#comparing-guest-behavior) measure specific guest-visible results. A passing result can still use a Linux operation in the guest or a confined worker.

* This is a hybrid runtime. It has no complete userspace Linux kernel, independent virtual memory manager, full VFS or general process checkpoint/restore. Missing features include full CRI integration and parts of the runsc command and option set.
* OCI parsing supports a subset of 1.x. Unsupported sections include arbitrary namespace joins, custom ID ranges, arbitrary host devices, custom security labels and arbitrary cgroup paths. Outside the Docker shim the launch stub drops every Linux capability. A [virtual UTS grant](#guest-hostname-and-domain-name) is available in ptrace and systrap modes. For non-root callers, supplementary host groups can remain effective despite the single GID mapping. The runtime rejects unknown, duplicate and escaped field names in fixed OCI objects. Annotation keys and other free-form maps have their own validation. Do not rely on a successful launch as verification of an arbitrary OCI policy.
* The kernel version reported by the guest is synthetic. CPU, memory, task and procfs views are incomplete. Process accounting and statistics have different precision depending on delegated controllers. Untrusted callers, hostile images and adversarial guests are outside the tested use case.

## Verification

```sh
blood check
blood test
blood lint
blood build --release -o runb
python3 tests/discovery.py
python3 tests/resume_workload.py
python3 tests/signal_stack.py
python3 tests/thread_state.py
python3 tests/integration.py
RB_PLATFORM=ptrace python3 tests/integration.py
RB_PLATFORM=notify python3 tests/integration.py
RB_PROXY=shared python3 tests/integration.py
RB_PROXY=exclusive python3 tests/integration.py
python3 tests/syscall_matrix.py --runsc /path/to/runsc --gaps
python3 -B tests/compare_network.py --runsc /path/to/runsc --strict
python3 -B tests/compare_network.py --linux --strict
python3 -B tests/compare_ipc.py --runsc /path/to/runsc --nofile 1024
python3 -B tests/compare_ipc.py --linux --nofile 1024 --strict
python3 -B tests/compare_sysv.py --runtime ./runb --strict
python3 -B tests/compare_mqueue.py --runtime ./runb --strict
python3 -B tests/compare_sysv.py --runtime ./runb --runsc /path/to/runsc
python3 -B tests/compare_process.py --runsc /path/to/runsc
python3 -B tests/compare_process.py --delivery --runsc /path/to/runsc --strict
python3 -B tests/compare_process.py --children --runsc /path/to/runsc --strict
python3 -B tests/compare_vfs.py --runsc /path/to/runsc --strict
python3 -B tests/compare_vfs.py --virtual --runsc /path/to/runsc --strict
python3 tests/compare.py --runsc /path/to/runsc
python3 tests/benchmark.py --runsc /path/to/runsc --warmup 3 --iterations 30
python3 tests/checkpoint.py --runsc /path/to/runsc
python3 tests/transfer.py --runs 9
python3 tests/transfer.py --runs 9 --ipv6
python3 tests/transfer.py --runs 15 --mib 32 --upload --compare /path/to/other/runb
```

Set `RB_CGROUP_ROOT` to a delegated cgroup v2 parent with CPU, memory and PID controllers to run the resource tests, including a deliberate OOM kill inside a 32 MiB test cgroup. On a parent with delegated I/O, set `RB_BLOCK_DEVICE` to an available whole device number such as `8:0` to exercise per-device throttles on the test leaf. The packet tests use local echo servers and require `/dev/net/tun`. The integration suite assumes a Linux host with Python 3.13 or newer (including ctypes, sqlite3 and timerfd support), `cc`, ldd, a POSIX shell and coreutils. It creates temporary bundles and state roots. The proxy runs require `/dev/fuse` and test private overlays wherever a writable mount is needed. The default run skips FUSE-specific cases if the device is unavailable. The runtime runs independently of runsc. The comparison and benchmark drivers use a separate runsc binary. The database test also invokes it if you pass `--runsc`.

The default network comparison checks IPv4 and IPv6 loopback, deferred accepts, UDP errors, TCP truncation and error-queue reads that leave ordinary bytes queued. Use `--linux --strict` to compare all cases with a private Linux network namespace. Use `--runsc PATH --include-differences` to show the same cases against gVisor. These additional observations cover TCP timestamp inheritance, idle socket writability, the error returned on an empty error queue and mixed waits with a receive threshold.

Pass `--samples 7` to [the network comparison](tests/compare_network.py) for median transfer times and two-process request latency on loopback. The client checks each response before sending another request. The HTTP cases reuse a TCP connection or open a new one per request. The UDP cases echo 128 bytes or 4 KiB. A single-process datagram test uses a named destination and 64 two-byte buffers. The UDP batch and stamp rows report time per datagram for connected bursts of 16 × 1,200 bytes using `sendmmsg` and `recvmmsg`. The stamp row also requests a source address and a `SO_TIMESTAMP` record per packet. Separate samples measure `getpeername`, `SO_TYPE` and `recvmsg(MSG_PEEK)` on an accepted TCP connection. Timings exclude the first warmup batch.

The [syscall matrix](COMPATIBILITY.md#syscall-behavior) lists **19 syscalls blocked by default** that the reference declares fully or partially supported. With `--optional`, the matrix enables guest Landlock and io_uring and lists 14. Adding `--allow-mlock` leaves 11. No count measures how much of each permitted call works.

The [file-backed SQLite test](tests/integration.py) saves a transaction in rollback journal mode on `/tmp`. Each replay checks the reserved lock from another process, commits a further insert and runs `PRAGMA integrity_check` on the reopened database. This test does not cover external clients, WAL or applications that require stable inode numbers.

The [checkpoint workload](tests/resume_workload.py) snapshots a Python asyncio loop with a signal callback, a suspended socket reader, a TCP listener, a partially sent request on an accepted loopback connection, a queued Unix socket message and an open SQLite transaction. It resumes twice from each image, delivers SIGUSR1, commits and verifies the result over the original TCP stream and a fresh connection. A [native fixture](tests/signal_stack.py) verifies two deliveries on the alternate stack, including the handler's temporary signal mask. The [pthread test](tests/thread_state.py) holds a robust mutex over the checkpoint, checks its registrations and recovers a lock abandoned by a new thread. These tests run with each compression mode. Add `--proxy shared` or `--proxy exclusive` to exercise the proxy.

### OCI guest checks

The [OCI test driver](tests/oci.py) uses a static `runtimetest` from [opencontainers/runtime-tools](https://github.com/opencontainers/runtime-tools/tree/bd3b0bd00f44e15f0f1ff4130c61dbea1b1c56cc). Build that external guest in the runtime-tools checkout with `CGO_ENABLED=0 go build -mod=vendor -o runtimetest ./cmd/runtimetest`. For optional offline validation install Python jsonschema 4.18 or newer and use the [OCI 1.2.1 schema directory](https://github.com/opencontainers/runtime-spec/tree/v1.2.1/schema). From bVisor, run the following command.

```sh
python3 tests/oci.py --runtimetest /path/to/runtimetest --schema /path/to/runtime-spec/schema
```

The driver validates the TAP plan, test numbers and individual outcomes. It tests the generated bundle and an extended bundle with explicit ID maps, empty capabilities, path restrictions, two character device aliases, a FIFO, a network sysctl and an OOM score adjustment. Both passed schema validation in default, shared and exclusive modes. At the mandatory level, the generated fixture passed 65 checks and skipped 34. The extended fixture passed 294 and skipped 31. Add `--proxy shared` or `--proxy exclusive` for the filesystem variants. At `--level should` the checker flags the filesystem type at `/sys`. The runtime supplies [a private tree on tmpfs](COMPATIBILITY.md#mount-restrictions) to keep the host sysfs out of the guest. These focused tests leave other OCI requirements unverified.

### OCI lifecycle checks

The [lifecycle driver](tests/oci_lifecycle.py) runs seven unmodified host validators from the same runtime-tools revision. It supplies a temporary root filesystem with a static BusyBox and `runtimetest`, isolates the state directory and requires every TAP assertion to pass. Build the validators in the runtime-tools checkout.

```sh
mkdir -p validators
for suite in create state delete kill kill_no_effect misc_props config_updates_without_affect start pidfile killsig default
do
    CGO_ENABLED=0 go build -mod=vendor -o "validators/$suite" "./validation/$suite" || exit 1
done
```

Run the driver from this repository.

```sh
python3 tests/oci_lifecycle.py --validators /path/to/validators \
    --busybox /path/to/busybox-static --runtimetest /path/to/runtimetest
```

The selected validators passed 21 checks per filesystem mode. Use `--proxy shared` or `--proxy exclusive` for a private writable root overlay. The `config_updates_without_affect` validator checks the start result after replacing the configuration. It does not verify every configuration field inside the guest.

The following additional suites are available with `--suite NAME` and have known failures on this fixture. They are excluded from the count above.

* [start](https://github.com/opencontainers/runtime-tools/blob/bd3b0bd00f44e15f0f1ff4130c61dbea1b1c56cc/validation/start/start.go) expects a successful call in its missing-process assertion. The runtime returns the [required error](https://github.com/opencontainers/runtime-spec/blob/v1.2.1/runtime.md#start). Proxy writes also stay inside the overlay.
* [pidfile](https://github.com/opencontainers/runtime-tools/blob/bd3b0bd00f44e15f0f1ff4130c61dbea1b1c56cc/validation/pidfile/pidfile.go) validates the PID and then tries to kill `true`, which can already have exited.
* [killsig](https://github.com/opencontainers/runtime-tools/blob/bd3b0bd00f44e15f0f1ff4130c61dbea1b1c56cc/validation/killsig/killsig.go) launches a background shell command. BusyBox tries to open `/dev/null` under a deny-all device rule. The shell exits before signal delivery.
* `default` tests the upstream generator's requested capabilities, no-new-privileges setting and sysfs mount. This runtime drops all capabilities, requires no-new-privileges and uses a synthetic system tree.

Run `python3 -B tests/latency.py --file-io --runsc /path/to/runsc` to compare operations through two aliases of the same tmpfs file. The high alias uses slot 520 to exercise virtual descriptor dispatch. The test checks their shared offset outside the timed intervals.

### Application workloads

The optional [application driver](tests/workloads.py) creates and extracts a compressed source archive, compiles a small C program with `cc` and runs it inside the guest. Supply a standalone Node.js executable for a second guest that starts a worker thread, handles 32 concurrent HTTP requests over private loopback and checks the files written for each reply. The following commands passed with Node.js 24.19.0 on the test host.

```sh
node_bin="$(node -p process.execPath)"
python3 tests/workloads.py --node "$node_bin"
python3 tests/workloads.py --node "$node_bin" --proxy shared
python3 tests/workloads.py --node "$node_bin" --proxy exclusive
```

The same driver accepts `--jdk /path/to/jdk` for a JDK 21 or later. It runs javac, starts 512 virtual threads to write disjoint values in a mapped file and starts a second JVM to verify every value. OpenJDK 21.0.13.1 passed in all three modes. With an unpacked Debian JDK, include the directory targeted by the configuration symlinks.

```sh
java_root=$(mktemp -d)
(
    cd "$java_root" || exit 1
    apt-get download openjdk-21-jdk-headless openjdk-21-jre-headless
    for pkg in ./*.deb; do dpkg-deb -x "$pkg" files; done
)
python3 tests/workloads.py --jdk "$java_root/files/usr/lib/jvm/java-21-openjdk-amd64" \
    --jdk-config "$java_root/files/etc/java-21-openjdk"
```

### Disposable database tests

[The database driver](tests/databases.py) runs Redis and PostgreSQL on private Unix sockets with fresh data directories in guest tmpfs. It verifies Redis values and lists after saving and restarting the server. For PostgreSQL, it inserts 5,000 rows, rolls back a deletion, requests a SQL checkpoint, restarts PostgreSQL and checks the count, sum and a row by key. Both tests passed on bVisor and runsc with Redis 8.0.2 and PostgreSQL 17.12 in default, shared proxy and exclusive proxy modes. Each restart happens within one running container.

The driver copies trusted executables and libraries into a dedicated read-only root. It mounts the system Python library and selected PostgreSQL modules and data read-only. Only use a trusted package prefix, since dependency discovery runs `ldd` on the executables.

On Debian with both servers and their clients installed, run `python3 tests/databases.py --redis --postgres 17`. To use an unpacked Debian 13 package tree without installing services, run the following in the repository.

```sh
packages=$(mktemp -d)
(
    cd "$packages" || exit 1
    apt-get download redis-server redis-tools postgresql-17 postgresql-client-17 libicu76 libpq5 liblzf1
    for pkg in ./*.deb; do dpkg-deb -x "$pkg" root; done
)
python3 tests/databases.py --prefix "$packages/root/usr" --redis --postgres 17
python3 tests/databases.py --prefix "$packages/root/usr" --redis --postgres 17 --proxy shared
python3 tests/databases.py --prefix "$packages/root/usr" --redis --postgres 17 --proxy exclusive
```

To compare both runtimes on identical bundles, append `--runsc /path/to/runsc`. Add `--runs 9` to take nine samples per runtime after one warmup. Each repetition starts from an empty tmpfs. The driver alternates runtime order and checks the result of every run.

The [checkpoint loader](src/loader_slots.blood) stages files outside every saved descriptor number. When the last slot is occupied, it places temporary mapping and inotify inputs into holes. It updates the byte offsets and Unix datagram sender indices for the new ordering. The [last-slot test](tests/integration.py) verifies alias offsets, pipe data, socket messages and close-on-exec flags with both file limits set to 128. A fork test restores different event counters at slot 127 in a parent and child under the same limits.

### Comparing guest behavior

Run `make check-workloads RUNSC=/path/to/runsc` after building `runb`. Use `PLATFORM=ptrace` to repeat on ptrace. The [comparison](tests/compare_workloads.py) checks the expected number and names of observations and fails when bVisor differs from the target. The target is Linux except for the virtual filesystem and session keyring views. The last column shows gVisor results against the same Linux baseline where available. A dash means there is no separate gVisor score. The probes need Linux user namespaces, `unshare`, `setpriv`, `ip`, and writable tmpfs at `/dev/shm`. The Linux credential probe runs in new user and IPC namespaces with a single UID and GID mapping, no new privileges, locked NOROOT and all capability sets empty. The network probe brings up only loopback in its new namespace.

These focused comparisons use gVisor `release-20261222.0`. Each count is the number of matching observations for one run. Results for systrap and ptrace agreed. The probes exercise selected public interfaces and do not measure isolation.

| Probe | Matches | What the comparison covers |
| --- | ---: | --- |
| [Files and descriptors](tests/compare_vfs.py) | 223/223 | Compared with Linux on tmpfs, including both directory record layouts, user attributes, synchronous vector I/O, append, alias offsets, replacement, signal ownership queries, pipe controls, redirected streams, counters, seals, range copies, sendfile, mapped data and open file description locks |
| [Filesystem IDs and residency](tests/compare_vfs.py) | 11/11 | Compared with gVisor using `--virtual` on path and descriptor queries, untouched and protected pages, and a gap between mappings |
| [Unix sockets](tests/compare_unix.py) | 75/75 | Compared with Linux as root and UID 123 on systrap and ptrace. Both match gVisor on 68/75 observations. Results differ on peer groups and the sizes of full buffers. Notify matches Linux on 60/75, with differences in sender credentials |
| [Networking](tests/compare_network.py) | 172/172 | Compared with Linux on private IPv4 and IPv6 loopback, 1,024-vector messages and the 1,025-vector error, unread byte counts, UDP batches with source addresses and timestamps, deferred accepts, truncation and queue isolation. The same checks match gVisor on 140/172 observations. Differences include TCP timestamp inheritance and delivery, idle TCP writability, error-queue errno and mixed waits. As on Linux, a pipe can wake a wait while a TCP stream below `SO_RCVLOWAT` stays outside the readable set |
| [Processes](tests/compare_process.py) | 113/113 | Compared with Linux on task identity, signals, waits, clocks, sleep deadlines, timers, heap changes and memory protection. All three backends matched gVisor on 106/113 observations |
| [Child status](tests/application_waits.py) | 40/40 | Compared with Linux on stops, continuation, terminal status, job and pidfd polling, and child accounting |
| [Timer signals](tests/application_delivery.py) | 35/36 | Compared with gVisor on overruns, thread selection, masks and competing readers |
| [Credentials and IPC](tests/compare_ipc.py) | 105/121 | Differences include securebits, supplementary groups, unmapped ID errors, POSIX queues, indexed SysV queries, message selection and semaphore undo |
| [System V operations](tests/compare_sysv.py) | 172/205 | Differences include mode checks, invalid semaphore indices, short message buffers and indexed metadata queries |

Against Linux, the [private IPC probe](tests/compare_ipc.py) matched 70 of 70 observations as both guest root and a non-root user on systrap and ptrace with descriptor limits of 512 and 1024. On the notify backend, 69 of 70 matched. Registering `mq_notify` with `SIGEV_NONE` returned `EPERM` there. Even a signal-free registration reserves the queue until a message arrives or the owner closes any alias. The notify backend lacks confirmation of successful exec and range closes, so it cannot reliably tell when to release that reservation. The Linux probe covers a subset of the interfaces in the gVisor comparison.

The separate [System V probe](tests/compare_sysv.py) matched Linux on **205 of 205 observations** for guest root and for UID 123 on systrap, ptrace and notify. It checks message selection and consumption, semaphore limits and error codes, shared memory permissions and legacy control flags. It runs the Linux side in a private IPC namespace with capabilities dropped.

The [POSIX queue probe](tests/compare_mqueue.py) matched Linux on **232 of 232 observations** for the same users and backends. It covers open flags, duplicate descriptors, permissions, priority order, deadlines, readiness and resource limits.

On traced private standalone and Docker workloads, Blood [keeps message data](src/queue_store.blood) for up to 512 messages and 128 KiB per sandbox, with a maximum of 128 messages for one queue. It chooses the first message at the highest priority and verifies the Linux receipt before copyout. The `mqueue_owned_messages_total` metric counts matching selections. [Descriptor export and history eviction](tests/posix_owned.py) leave the original payload available through Linux. A queue needs a complete history starting from empty to return to local delivery.

While a notification or waiter holds a private queue open, Blood [tracks the queue's capacity and occupancy](src/queue_depth.blood). Reads of `mq_curmsgs`, send and receive checks and refills can use that state even after message history eviction. A direct handoff leaves the count unchanged. Each caller still sees the status flags of its own open description. The `mqueue_pinned_attributes_total` metric counts these lookups.

The [queue metadata test](tests/posix_detached.py) keeps a registration alive across unlink and immediate reuse of its name. Readable descriptors still identify the old queue and its original registering process. On Linux/amd64, `preadv` and `preadv2` take the full offset from the fourth argument. The latter accepts `RWF_HIPRI` and advances the shared file position when the offset is −1.

On the same file probes, gVisor matched Linux on 206 of 223 observations. It rejected per-call append overrides, returned `ENOTTY` for a regular file byte count and cleared the supplied range in four queries that found no conflicting lock. On a pipe and a regular file with no signal owner, gVisor left the extended owner buffer untouched and returned `EINVAL` for the owner UID and lease queries.

All three bVisor backends matched Linux on the [child status probe](tests/application_waits.py). gVisor matched 38 of 40 observations. It reported zero for the continuation status in `SIGCHLD` and zero minor faults for a child after `wait4`. Linux and bVisor reported `SIGCONT` and a positive minor fault count.

The [timer delivery probe](tests/application_delivery.py) reserves timer ID zero before measuring a second timer. All three bVisor backends matched Linux on 36/36 observations. gVisor returned zero in `signalfd_siginfo.ssi_tid` for the second timer. Linux and bVisor reported its actual ID.

The [process probe](tests/compare_process.py) disarms a running `SIGEV_NONE` timer. On Linux 6.12.122, Linux, bVisor and gVisor all reported zero from `timer_gettime` and from the next `timer_settime`. On Linux 6.12.113, Linux and bVisor retained the old deadline in both calls. Linux and bVisor also returned `EINVAL` for a zero-duration sleep on the caller’s own thread CPU clock, whether the caller identified itself by zero or an explicit TID. gVisor returned success. On the same host Linux and bVisor rejected two unknown protection bits and conflicting growth directions in `mprotect`. gVisor accepted all three.

Run the IPC comparison with `--nofile 1024` to include queue registrations on a tracked table. A difference can represent extra functionality. For example, the reference returned `ENOSYS` for POSIX queue operations that completed in bVisor.


`python3 tests/compare.py --runsc /path/to/runsc` runs [the comparison driver](tests/compare.py) against separate temporary OCI bundles with the same content. It needs a system Python at `/usr/bin/python3` with a self-contained standard library and ctypes. It reports each observation and exits nonzero on a difference when passed `--strict`. Add `--abi` to exercise the [descriptor](tests/descriptors.py), [NUMA](tests/numa.py), [scheduling](tests/schedule.py), [empty session keyring](tests/keyrings.py), [native AIO](tests/aio.py), [guest Landlock](tests/landlock.py) and [io_uring](tests/uring.py) suites in fresh guests on both runtimes. These suites check additional invariants separately from the observation count.

On the test host, **66 of 68 observations agreed** in default, shared proxy and exclusive proxy runs. These include the PID and parent PID, environment, file limits, pipes, hard links, directory entries, sysctl directory lookups and selected defaults, extended attributes, file and pipe copies, scheduling, NUMA policies, session keyrings, private and shared file mappings, range writeback, guest sync, syncfs errors, AIO completion, self pidfd duplication, self memory transfers, namespace queries, unprivileged `setns` and mount errors, IPC, sockets, pause, resume and the exit status after SIGTERM. Two differed.

* Both processes reported UID and primary GID zero. The reference returned an empty supplementary group list. The rootless bVisor process returned `[65534, 0]`, reflecting inherited groups under the single-GID mapping. This affects actual access checks. A non-root caller here cannot clear those groups before creating the namespace, and the [unprivileged GID map requires disabling setgroups](https://man7.org/linux/man-pages/man7/user_namespaces.7.html). When the launcher can call `setgroups`, bVisor drops the inherited list and installs only the requested copies of the mapped primary GID. The [offline VM test](tests/docker_credentials.c) checks an empty list, duplicate groups, socket peer information and access to group-readable files.
* Under `--network=none`, bVisor supplied the loopback MTU at `/sys/class/net/lo/mtu`. The reference returned ENOENT for that path.

Use `--proxy shared` or `--proxy exclusive` with the comparison or timing scripts to set `--directfs=false`, both file-access flags and `--overlay2=none` identically on both runtimes. These observations cover one fixture and do not measure overall compatibility.

### Thread policies and live statistics

The [policy benchmark](tests/policy_owners.py) holds threads with independent scheduling, keyring and memory policy state. It checks every call and verifies each worker’s state again at exit. Run `python3 tests/policy_owners.py --threads 64 --runs 11 --loops 1500` with a release build. Median microseconds per operation on the development host with notifications were 7.119 for `sched_getscheduler`, 8.487 for `keyctl` and 11.006 for `set_mempolicy`. With one thread the medians were 8.145, 9.733 and 13.596. These values include the Python call overhead.

[Per-thread tracking](src/thread_policies.blood) checks the target thread on lookup and reaps stale owners on insertion or checkpoint. In seven paired development runs of 750 iterations with 64 threads, median times for those three calls fell from 62.850, 68.646 and 71.488 microseconds to 11.488, 14.291 and 17.508. With one thread all three rose slightly, from 8.661, 9.826 and 14.236 to 9.718, 13.073 and 14.327.

Use `python3 tests/control_stats.py --processes 64 --runs 401` to time requests to a running supervisor. Add `--cgroup-root "$PARENT"` for a delegated v2 leaf and `--compare /path/to/other/runb` to alternate two builds. The [benchmark](tests/control_stats.py) checks every reply’s process count outside the timed interval. Each guest process has one thread. The [statistics collector](src/proc.blood) uses delegated totals when available. Otherwise it collects current values from the container’s private procfs. Task counts from `pids.current` include threads. The fallback counts process leaders and loses CPU and I/O usage as they exit.

The following medians in milliseconds compare two development builds of bVisor before and after the accounting changes. Each pair ran with 64 processes and eight warmups on 2026-12-24. This host delegates CPU, memory and PID controls, so the event stream still scans live I/O counters.

| Operation | No controllers before | After | Delegated before | After |
| --- | ---: | ---: | ---: | ---: |
| `usage` | 4.519 | 2.349 | 0.345 | 0.313 |
| `events` | 3.315 | 2.211 | 3.401 | 1.456 |
| `export-metrics` | 2.590 | 1.159 | 3.314 | 0.389 |
| `shim-stats` | 2.618 | 1.185 | 3.991 | 0.716 |

### Checkpoint and restore timing

[The checkpoint driver](tests/checkpoint.py) builds a small C guest with `cc`. It touches each page of an 8 MiB allocation and opens 64 close-on-exec event counters. Each restored guest verifies the program break, grows its stack by 1 MiB, checks all counters and descriptor flags, and checks every touched page. Use `--descriptors 512 --regular-files` for independent opens of one file at distinct offsets. Forked workloads reserve two descriptors and accept up to 510 data descriptors. `--ptrace` selects that platform for both runtimes. The 16-thread variant starts 15 extra pthreads with 256 KiB stacks. Each worker waits on a condition variable and verifies its guest thread ID on wakeup. The main thread checks the thread-local value returned by each join. The eight-process variant uses two extra event counters as barriers. Each child modifies one page per 256 KiB and checks its guest PID, parent, heap, private bytes and descriptor flags on resume. The parent checks its original data and all seven exit codes. In the eight-generation variant, each process forks at most one child and checks that child’s exit code. Every descendant verifies its own parent PID and private page contents. Both runtimes get an identical OCI bundle on tmpfs, a single explicit UID and GID mapping for the caller, `--ignore-cgroups` and `--network=none`. This user namespace configuration works with the reference restore command, which rejects the `--rootless` flag.

On 2026-12-23 the Blood release build and runsc release-20261222.0 each ran three warmups and 15 timed samples per row, alternating order. The save timer covers the checkpoint CLI after the guest reaches its barrier. The restore timer includes launch, resume, verification and guest exit. Both times are medians in milliseconds. Image sizes are median allocated KiB across all files in each image directory, including metadata. These tests exclude bundle preparation and source startup and deletion.

| Workload | Filesystem | Compression | Save bVisor | Save runsc | Restore bVisor | Restore runsc | KiB bVisor | KiB runsc |
| ---: | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 thread | default | none | 12.320 | 25.936 | 24.415 | 70.225 | 8,424 | 8,396 |
| 1 thread | default | flate-best-speed | 11.865 | 33.974 | 22.618 | 98.081 | 92 | 96 |
| 1 thread | shared | none | 13.248 | 26.297 | 29.043 | 76.191 | 10,508 | 8,396 |
| 1 thread | shared | flate-best-speed | 16.964 | 33.115 | 33.460 | 90.866 | 92 | 96 |
| 1 thread | exclusive | none | 12.827 | 26.006 | 24.660 | 76.539 | 10,508 | 8,396 |
| 1 thread | exclusive | flate-best-speed | 13.566 | 34.631 | 26.006 | 95.534 | 92 | 96 |
| 16 threads | default | none | 17.515 | 29.574 | 33.400 | 73.885 | 8,652 | 8,588 |
| 16 threads | default | flate-best-speed | 18.599 | 35.310 | 32.897 | 94.492 | 156 | 120 |
| 16 threads | shared | none | 20.476 | 28.001 | 40.460 | 75.663 | 10,732 | 8,588 |
| 16 threads | shared | flate-best-speed | 22.986 | 37.391 | 41.991 | 103.384 | 156 | 120 |
| 16 threads | exclusive | none | 19.160 | 29.343 | 35.531 | 79.463 | 10,732 | 8,588 |
| 16 threads | exclusive | flate-best-speed | 19.970 | 37.124 | 37.311 | 95.701 | 156 | 120 |
| 8 processes | default | none | 47.130 | 73.009 | 39.522 | 119.558 | 9,492 | 66,344 |
| 8 processes | default | flate-best-speed | 50.303 | 75.359 | 34.693 | 201.499 | 140 | 472 |
| 8 processes | shared | none | 48.204 | 67.561 | 37.101 | 107.058 | 11,572 | 66,344 |
| 8 processes | shared | flate-best-speed | 65.789 | 82.845 | 43.235 | 220.840 | 140 | 476 |
| 8 processes | exclusive | none | 48.318 | 71.654 | 40.430 | 126.680 | 11,576 | 66,344 |
| 8 processes | exclusive | flate-best-speed | 55.978 | 80.285 | 39.943 | 210.595 | 140 | 476 |
| 8 generations | default | none | 41.288 | 66.287 | 34.529 | 110.220 | 9,528 | 66,416 |
| 8 generations | default | flate-best-speed | 44.857 | 75.271 | 37.020 | 195.300 | 148 | 476 |

This guest reuses clean ranges from libc and the dynamic linker in compressed images and raw direct-mode images. Raw proxy images include those pages to avoid an extra read through FUSE. In an earlier build that embedded those ranges, the default compressed image occupied 1,136 KiB. The savings depend on the amount of clean file-backed memory and require unchanged inputs. For the forked guest, bVisor stores private page differences relative to the parent. The two runtimes use distinct formats and support different workloads. These numbers only describe this fixture.

To repeat a row, run `python3 tests/checkpoint.py --runsc /path/to/runsc --warmup 3 --iterations 15`. Add `--threads 16` for the multithreaded case, `--processes 8` for seven direct children or `--processes 8 --chain` for eight generations. Combine `--threads N` and `--processes P` to give each process N threads including its leader. Mixed runs initialize pthread signal handling before the first fork. The limit is 255 workers in addition to the process leaders. Use `--private-mib M` for M additional MiB mapped separately by each child after it forks. For a proxy mode add `--proxy shared` or `--proxy exclusive`. To compress both images add `--compression flate-best-speed`. The default is `none`.

The larger [checkpoint fixtures](tests/checkpoint.py) below used runsc release-20261222.0 on the same host on 2026-12-24. Each row shows medians in milliseconds from nine alternating pairs after two warmups. Use the default filesystem and compression settings. The guest verifies every page, event counter and worker after restore. The restore time includes those checks and program exit. Disk use is allocated KiB on tmpfs.

| Arguments | Save bVisor | Save runsc | Restore bVisor | Restore runsc | KiB bVisor | KiB runsc |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `--processes 32 --descriptors 8` | 101.094 | 218.571 | 64.799 | 245.366 | 13,292 | 264,908 |
| `--threads 64 --descriptors 8` | 27.508 | 29.966 | 59.700 | 84.955 | 9,376 | 9,136 |
| `--processes 8 --memory-mib 96 --no-hugepages --split-gaps --touch-every 256` | 35.593 | 252.663 | 245.133 | 501.068 | 3,908 | 6,620 |
| `--processes 8` | 56.621 | 81.251 | 49.976 | 143.182 | 9,536 | 66,344 |

The [page scanner](src/capture_pages.blood) now covers smaller private mappings such as the benchmark’s 256 KiB thread stacks. In 21 alternating pairs of development builds on the same host, reducing the threshold from 1 MiB to 64 KiB changed median save time from 76.393 to 70.079 ms for eight processes with eight threads each. With three processes and 22 threads each, it went from 53.928 to 51.153 ms. Both tests used 8 MiB, eight event counters, two warmups and the default filesystem without compression. Other tests were running during this comparison.

The following nine-pair release comparison ran after the other test jobs finished. Each row used eight event counters (`--descriptors 8`). The first column gives processes × threads per process. The sparse cases used `--no-hugepages --split-gaps --touch-every 256`. The private allocation is per child. Times are median milliseconds and disk usage is allocated KiB.

| Processes × threads | Memory | Save bVisor | Save runsc | Restore bVisor | Restore runsc | KiB bVisor | KiB runsc |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 8 × 8 | 8 MiB | 64.188 | 73.457 | 74.642 | 148.068 | 10,132 | 67,052 |
| 8 × 8 | 8 MiB, chain | 56.646 | 71.440 | 69.457 | 135.559 | 10,132 | 67,120 |
| 3 × 22 | 8 MiB | 51.790 | 43.080 | 64.300 | 111.711 | 9,500 | 25,732 |
| 8 × 1 | 64 MiB sparse + 32 MiB private | 28.958 | 184.903 | 130.598 | 485.750 | 3,628 | 5,612 |
| 8 × 4 | 64 MiB sparse + 32 MiB private | 44.331 | 186.813 | 141.005 | 500.018 | 3,912 | 5,972 |
| 8 × 1 | 96 MiB sparse | 27.691 | 241.625 | 83.493 | 485.455 | 3,856 | 6,616 |

In these tests bVisor restored all six guests faster. Saving three processes with 22 threads each took 8.710 ms longer than runsc. These timings depend on host load. In a separate run during integration testing with an earlier build, saving the chain took 161.846 ms on bVisor and 70.135 ms on runsc.

A subsequent [worker identity change](src/saved_workers.blood) reads the guest TID and checks the host TID using the pinned thread descriptor. In 21 alternating pairs of development builds after two warmups, median save time for the first three layouts changed from 59.853 to 56.054 ms, 57.525 to 55.272 ms and 44.306 to 40.047 ms. With 1 MiB and eight event counters, one process with 64 threads went from 27.265 to 25.414 ms. For 32 single-threaded processes the result was 68.611 to 67.352 ms. This last case was slower in an earlier run under load.

#### Descriptor metadata engines

On 2026-12-24 the release build and runsc release-20261222.0 ran the same guest with 128 descriptors, no additional memory allocation, direct filesystem access and the default platform. Each pair alternated order with two warmups and 11 timed iterations. The table gives median times in milliseconds and median logical image size in bytes. Restore includes checking every descriptor and exiting. Other builds and tests were running on this host.

| Descriptors | Engine | Compression | Blood save | runsc save | Blood restore | runsc restore | Blood bytes | runsc bytes |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Eventfds | graph | none | 10.414 | 37.520 | 23.814 | 100.727 | 552,403 | 204,592 |
| Eventfds | wire | none | 10.181 | 41.768 | 22.912 | 115.288 | 501,124 | 264,473 |
| Eventfds | wire | flate-best-speed | 11.866 | 50.628 | 23.212 | 98.241 | 62,056 | 72,677 |
| Regular files | graph | none | 11.025 | 44.118 | 27.065 | 116.954 | 551,251 | 199,714 |
| Regular files | wire | none | 10.771 | 34.718 | 23.739 | 90.650 | 499,972 | 261,816 |
| Regular files | wire | flate-best-speed | 11.716 | 47.420 | 23.301 | 101.915 | 60,877 | 71,456 |

The uncompressed Blood images were sparse. With wire metadata the median allocated sizes were 225,280 bytes for eventfds and 221,184 bytes for regular files. The matching runsc wire images allocated 270,336 and 266,240 bytes. Both runtimes use their own image formats. These measurements cover only the two descriptor workloads.

Use `python3 tests/checkpoint.py --runsc /path/to/runsc --descriptors 128 --memory-mib 0 --iterations 11 --warmup 2 --state-engine wire`. Use `--state-engine graph` for the default metadata format. Add `--regular-files` or `--compression flate-best-speed` for the corresponding rows.

### Larger file tables and thread groups

After the [inherited file page checks](src/capture_pages.blood), [numeric directory reader](src/proc_numbers.blood), [batched worker setup](src/resume_batch.blood) and [thread policy](src/thread_policies.blood) changes, the [checkpoint comparison](tests/checkpoint.py) ran again with runsc release-20261222.0 on 2026-12-24. Each entry is the median of 11 alternating pairs after two warmups with `--memory-mib 1`, no compression and default filesystem access. The first two rows use `--descriptors 512`. The first also uses `--regular-files` to open the same file independently at different offsets. All remaining rows use `--descriptors 8`. Thread counts are processes × threads per process. Times are milliseconds. Restore includes guest verification through exit. Disk usage is allocated KiB.

| Workload | Save bVisor | Save runsc | Restore bVisor | Restore runsc | KiB bVisor | KiB runsc |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 512 open files | 27.042 | 27.203 | 31.471 | 68.318 | 3,556 | 1,248 |
| 512 event counters | 28.308 | 29.937 | 27.053 | 77.029 | 3,560 | 1,268 |
| 64 processes | 89.721 | 117.242 | 82.062 | 292.508 | 3,788 | 70,968 |
| 64-process chain | 99.097 | 120.205 | 102.858 | 331.315 | 3,788 | 71,708 |
| 1 × 128 threads | 51.912 | 45.164 | 93.544 | 147.912 | 3,220 | 2,720 |
| 4 × 32 threads | 68.523 | 44.423 | 92.832 | 144.843 | 2,884 | 6,056 |
| 8 × 16 threads | 69.432 | 53.759 | 92.720 | 171.339 | 2,936 | 10,472 |

bVisor restored all seven workloads faster and saved four faster. The 512 independent opens were close, with a 0.161 ms difference. In a previous nine-pair run they took 31.146 ms on bVisor and 26.601 ms on runsc. All three threaded layouts took longer to save in both runs. The two 512-descriptor images used over twice the space of the reference images. With 64 processes the shared base image kept both layouts below 4 MiB.

A later [thread identity change](src/saved_workers.blood) reduced median save time in 15 alternating development-build pairs after one warmup. With the same 1 MiB workload and eight eventfds, a single 128-thread process fell from 47.545 to 37.854 ms, 4 × 32 from 50.702 to 49.232 ms, 8 × 16 from 55.731 to 50.592 ms and 64 single-threaded processes from 95.664 to 82.188 ms. The threaded restores took 1–6 ms longer. The host was also running sanitizer tests.

A repeat of the seven-workload comparison with the updated release build had lower bVisor medians on six saves and six restores. The host was busy with other tests. The table shows both outcomes for the two mixed process and thread workloads, using 11 pairs after two warmups each time. The one-minute host load average started at 13.19 for the full comparison and 5.55 for the repeat. These runs show that the relative results can change under load.

| Threads | Run | Save bVisor (ms) | Save runsc (ms) | Restore bVisor (ms) | Restore runsc (ms) |
| --- | --- | ---: | ---: | ---: | ---: |
| 4 × 32 | Full comparison | 105.968 | 104.623 | 289.851 | 321.134 |
| 4 × 32 | Repeat | 45.707 | 62.249 | 156.741 | 199.529 |
| 8 × 16 | Full comparison | 106.560 | 118.516 | 456.286 | 325.384 |
| 8 × 16 | Repeat | 59.671 | 72.854 | 201.555 | 216.762 |

### Root filesystem archive export

Run `python3 tests/archive_benchmark.py --runsc /path/to/runsc --runs 17` to compare [upper-layer exports](tests/archive_benchmark.py). Each runtime starts from the same bundle with a memory overlay. The guest sleeps throughout the measurement. Each sample times the CLI through completion of `tar rootfs-upper --file` to a fresh file on tmpfs. Add `--stream` to redirect stdout into the new file. The benchmark reads every member and checks all bytes outside the timed interval. In stdout mode it counts the reference release’s diagnostic line in the measured bytes and skips that exact line before reading the tar.

Medians from 17 alternating pairs with three warmups on the Linux 6.12.113 amd64 host with runsc release-20261222.0, default file access and whole-second timestamps follow. Other tests ran on the host during the measurements.

| Workload | bVisor ms | runsc ms | bVisor allocated KiB | runsc allocated KiB |
| --- | ---: | ---: | ---: | ---: |
| 512 small files | 19.174 | 28.254 | 516 | 516 |
| 32 MiB dense | 34.950 | 44.637 | 32,772 | 32,772 |
| 32 MiB sparse | 4.711 | 10.146 | 12 | 12 |

Both runtimes wrote 11,776 bytes for the sparse case. In a separate 17-pair comparison the same archive took 3.775 ms through stdout on Blood and 10.087 ms on runsc. In 17 pairs against the preceding Blood build, [sparse encoding](src/archive_sparse.blood) reduced stdout output from 33,556,480 to 11,776 bytes and median time from 26.702 to 4.545 ms. Using `--file`, the previous exporter could already skip writes across holes. The archive’s allocation fell from 16 to 12 KiB and the median time from 4.830 to 4.061 ms.

### Sparse and dense memory

On 2026-12-24, the checkpoint benchmark used `--memory-mib 128 --warmup 3 --iterations 15`, one thread, 64 eventfds, default filesystem access and tmpfs. The sparse guest writes one page every 8 MiB (`--touch-every 2048`). The dense guest writes one byte in every page. Both read and verify **all** pages after resume. These are medians of alternating pairs against runsc release-20261222.0. Times are milliseconds. Restore includes verification and exit. Disk use is allocated KiB.

| Pages | Compression | Save bVisor | Save runsc | Restore bVisor | Restore runsc | KiB bVisor | KiB runsc |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Sparse | none | 16.692 | 31.134 | 32.553 | 258.817 | 360 | 268 |
| Sparse | flate-best-speed | 35.290 | 33.602 | 33.445 | 264.129 | 224 | 60 |
| Dense | none | 104.371 | 132.300 | 137.583 | 163.547 | 131,308 | 131,276 |
| Dense | flate-best-speed | 94.308 | 118.484 | 145.090 | 250.895 | 336 | 688 |

In a separate 15-pair comparison with the previous bVisor build, raw sparse capture fell from 47.157 to 20.417 ms and restore fell from 153.639 to 38.702 ms. Compressed sparse capture fell from 101.188 to 30.448 ms and restore from 163.128 to 33.920 ms. Dense compressed capture rose from 111.328 to 116.365 ms. These allocations compress well. Results can change with the page contents, filesystem, memory pressure and checks performed after resume.

A subsequent 15-pair run with `--processes 4 --memory-mib 64` compared the fork capture change against the preceding build. With `--touch-every 2048`, each child modifies a different value halfway between successive parent writes. Median capture fell from 70.754 to 42.965 ms. With dense pages the medians were 114.661 and 114.285 ms.

The `--split-gaps` option gives each child a different page in every interval. `--no-hugepages` requests `MADV_NOHUGEPAGE` on the test mapping before writing. With `--processes 32 --descriptors 8 --memory-mib 96 --touch-every 256 --split-gaps --no-hugepages`, comparing populated pages per process reduced median capture from 250.917 to 83.496 ms in 11 alternating pairs against the preceding Blood build. Restore rose from 262.152 to 269.159 ms. With eight processes writing to the same offsets in separate address spaces (`--processes 8 --memory-mib 96 --touch-every 192 --no-hugepages`), capture went from 36.912 to 37.701 ms.

### Three-way runtime comparison

The following [benchmark](tests/benchmark.py) ran on 2026-12-25 under Linux 6.12.113, x86-64, with four virtual CPUs. The runtimes were a local release build of bVisor 0.1.0, gVisor `runsc release-20261222.0` and upstream `runc 1.6.1`. The benchmark invokes each OCI runtime directly, without a Docker daemon or VM.

```sh
make build
TMPDIR=/tmp python3 tests/benchmark.py --runsc /path/to/runsc --runc /path/to/runc --git-clone --warmup 3 --iterations 30
```

Each CLI ran as the same unprivileged user. They shared one OCI bundle on tmpfs with a read-only root, a private network namespace and explicit single-UID and single-GID mappings. bVisor and gVisor used `--network=none --ignore-cgroups`. Vanilla runc received only the state directory, command, bundle and container ID. The driver rotates the first runtime on each iteration, verifies output and exit status, and measures wall time from CLI invocation through teardown. Each entry gives the median and 95th percentile in milliseconds over 30 runs after three warmups.

The Git case runs `git clone --quiet --no-local /source.git /tmp/checkout` inside each container using Git 2.47.3. Before timing, the driver generates a one-commit repository with 2,048 deterministic binary files of 64 KiB each (128 MiB checked out, 128.10 MiB packed). Each run uses Git's upload-pack protocol and a fresh 512 MiB tmpfs. This avoids hardlinks and internet variability. Timing includes the checkout and checks of the commit ID, file count and first and last files. Real projects vary in file sizes, compressibility and history.

| Workload | bVisor | gVisor | runc |
| --- | ---: | ---: | ---: |
| `/bin/true` | 12.823 / 14.164 | 49.704 / 57.176 | 47.852 / 66.128 |
| Shell pipeline | 14.825 / 16.299 | 65.272 / 79.224 | 51.558 / 81.446 |
| 16 fork and exec operations | 30.495 / 40.909 | 110.081 / 169.595 | 61.043 / 72.315 |
| 64 shell file reads | 14.973 / 16.558 | 57.472 / 61.478 | 53.711 / 65.401 |
| 1,024 shell file reads | 42.210 / 79.622 | 127.330 / 159.251 | 66.928 / 83.178 |
| 4,096 shell file reads | 119.002 / 130.558 | 339.351 / 386.237 | 104.438 / 134.967 |
| Local Git clone (128 MiB) | 2111.077 / 2498.064 | 6437.450 / 7925.456 | 2002.544 / 2413.786 |
| Host-mounted JuiceFS read + SHA-256 (128 MiB) | 578.133 / 699.694 | 953.714 / 1316.492 | 599.832 / 753.217 |

The JuiceFS case gives all three runtimes the same read-only file bind from a host-side JuiceFS 1.4.2 mount. A local rclone 1.76.1 S3 server and SQLite metadata backed the volume. The fixture contained 128 MiB of random data in 32 objects. The test remounted the volume with `--cache-size 0`, requested page-cache eviction before each run and verified every digest against a host reference. Kernel and server caches can still affect timing. These numbers measure local S3 and include container startup and teardown. The [guest daemon test](#guest-fuse) measures a separate path.

To repeat the comparison with a 128 MiB file on an existing JuiceFS mount, add `--juicefs-file /mnt/juicefs/sample` to the benchmark command above. The driver checks the filesystem type and file size before timing.

### Measured wall time

One run on 2026-12-23 compared the Blood release build with the upstream `runsc release-20261222.0` binary. The machine had four virtual CPUs on an Intel Xeon Platinum 8259CL. Both programs used the same temporary OCI bundle on tmpfs and the same `--rootless --ignore-cgroups --network=none` flags. Each row had three warmups and 30 measured runs per runtime, alternating which program went first. The driver checks exit status and output. All values are milliseconds from starting the CLI through container teardown.

| Workload | bVisor median | runsc median | bVisor p95 | runsc p95 |
| --- | ---: | ---: | ---: | ---: |
| `/bin/true` | 11.237 | 51.068 | 13.983 | 56.366 |
| Shell pipeline | 13.927 | 71.809 | 19.299 | 106.182 |
| 16 fork and exec operations | 30.316 | 125.497 | 55.164 | 213.569 |
| 64 shell file reads | 13.740 | 63.238 | 21.034 | 90.306 |
| 1,024 shell file reads | 42.671 | 138.526 | 56.484 | 173.178 |
| 4,096 shell file reads | 134.387 | 371.124 | 153.122 | 477.194 |

These small workloads emphasize startup and cached file opens. The implementations perform different amounts of isolation work. The results do not establish general speed, production throughput, networking performance or security equivalence.

### Cost of the default protections

The [isolation benchmark](tests/isolation_benchmark.py) compares release builds before and after the [default protections](SECURITY.md#default-protections). Each value is the median of 31 runs after one warmup pair, alternating the order of the builds. The first pair of columns uses `--network=none`. The second uses `--network=sandbox` with delegated memory and PID controllers. Lower is better.

| Workload | None, `05a4878` | None, new defaults | Sandbox, `05a4878` | Sandbox, new defaults |
| --- | ---: | ---: | ---: | ---: |
| `runb do /bin/true`, ms | 64.615 | 64.600 | 114.820 | 114.667 |
| 4 KiB write and read, µs | 2.694 | 2.625 | 2.639 | 2.694 |
| Open, close and stat, µs | 123.907 | 120.501 | 131.225 | 136.062 |
| Create and close TCP socket, µs | 14.700 | 5.687 | 16.155 | 5.676 |
| 4 KiB TCP loopback, µs | 7.072 | 7.269 | 7.030 | 7.199 |
| 4 KiB UDP loopback, µs | 4.963 | 4.849 | 4.859 | 4.804 |

Only the first row includes startup and teardown. The other rows measure operations in Python on a private tmpfs file or over loopback. They exclude external traffic and relay throughput. TCP socket setup benefits from [kernel admission checks](#networking). The smaller differences can vary with host load.

```sh
python3 -B tests/isolation_benchmark.py --baseline /path/to/runb-05a4878 --runtime ./runb --runs 31
python3 -B tests/isolation_benchmark.py --baseline /path/to/runb-05a4878 --runtime ./runb --runs 31 \
  --network sandbox --cgroup-root "$RB_CGROUP_ROOT"
```

### Boot timeline comparison

Run `python3 tests/boot.py --runsc /path/to/runsc --iterations 15`, optionally adding `--proxy shared` or `--proxy exclusive`. The [driver](tests/boot.py) checks the timestamps and the root container record for each runtime. It alternates the order of the two runtimes and excludes the first two pairs. The timeline ends at guest release. The separate wall time includes CLI startup, executing `/bin/true` in the same OCI bundle and teardown.

Medians in milliseconds on 2026-12-24 with `--boot-times-log` enabled on both release builds follow. Other tests were running on the four-vCPU host. This is a loaded-host sample. The runtimes divide work between the loader and other stages differently.

| Filesystem | Blood timeline | runsc timeline | Blood through exit | runsc through exit |
| --- | ---: | ---: | ---: | ---: |
| Default | 39.840 | 186.041 | 63.723 | 311.583 |
| Shared | 85.285 | 200.287 | 116.075 | 334.147 |
| Exclusive | 62.523 | 137.590 | 98.690 | 260.641 |

Repeating the same 15-pair test after the other suites finished gave these medians in milliseconds. These runs used the release with the revised [restore stack placement](src/saved_stack.blood), before the CLI log and name cache changes. Both runtimes were sensitive to CPU contention. This measures one short command and includes no application workload.

| Filesystem | Blood timeline | runsc timeline | Blood through exit | runsc through exit |
| --- | ---: | ---: | ---: | ---: |
| Default | 7.820 | 25.721 | 12.638 | 48.765 |
| Shared | 12.415 | 30.580 | 21.307 | 55.947 |
| Exclusive | 10.451 | 29.687 | 19.159 | 55.380 |

### Database job wall time

On the same host, [the database tests](#disposable-database-tests) used the default filesystem mode and `--runs 9 --runsc /path/to/runsc`. Each sample measures the full `run` command. This includes the guest Python driver, database initialization, client commands, server restart, validation and shutdown. Preparing the bundle and the final cleanup command are outside the timer. The data lives on tmpfs, and the workload includes short waits for readiness. These times give no estimate of sustained query throughput or disk durability.

| Job | bVisor median | runsc median |
| --- | ---: | ---: |
| Redis 8.0.2 snapshot and restart | 240.13 ms | 637.72 ms |
| PostgreSQL 17.12 cluster initialization, transaction and restart | 1,613.05 ms | 2,580.13 ms |

### Guest operation latency

`python3 tests/latency.py --runs 15 --runsc /path/to/runsc` times [nine operations](tests/latency.py) from inside the same system Python interpreter in both guests. Each process warms up each operation 20 times before timing a batch. Each value below is the median of 15 batch averages, in microseconds per iteration. The timings include Python overhead and exclude container startup and shutdown. The guest reads a small file on the read-only root and creates sockets on the isolated network with diagnostic logging off. For the two copy tests it uses preallocated files on a single private tmpfs and verifies the copied bytes outside the timing loop.

The last two columns use `--ptrace` on the same benchmark, which selects `--platform=ptrace` on each CLI. The implementations intercept different sets of operations. bVisor adds tracing to its notification path for process creation, exec and signal handling. Runsc uses ptrace to intercept guest syscalls. [gVisor’s platform guide](https://gvisor.dev/docs/architecture_guide/platforms/#ptrace) describes this older mode and its overhead. The default columns are the relevant comparison for ordinary use.

| Operation | bVisor default | runsc default | bVisor ptrace | runsc ptrace |
| --- | ---: | ---: | ---: | ---: |
| `getpid` | 0.563 | 1.434 | 0.566 | 41.781 |
| `uname` | 8.729 | 2.427 | 10.846 | 46.145 |
| 4 KiB pipe write and read | 1.970 | 11.303 | 1.920 | 90.644 |
| TCP socket open and close | 12.779 | 17.069 | 12.816 | 110.111 |
| File open, read and close | 17.953 | 21.711 | 17.705 | 153.071 |
| `/proc/version` open, read and close | 42.089 | 20.728 | 43.453 | 144.233 |
| Fork, exit and wait | 636.696 | 8400.844 | 763.412 | 11685.391 |
| 1 MiB tmpfs copy with `copy_file_range` | 143.417 | 232.973 | 144.551 | 233.494 |
| 4 KiB tmpfs copy via pipe with `splice` | 2.475 | 16.954 | 2.555 | 89.799 |

In 31 alternating runs against the preceding release build, the [single-page output path](src/init_memory.blood) brought the default `uname` median from 17.032 to 8.575 µs. It uses [process_vm_writev](https://man7.org/linux/man-pages/man2/process_vm_readv.2.html) on all three platforms for synchronous replies to the supervisor’s direct init child. Crossing a page boundary adds a full mapping check through `/proc/PID/maps` before the write. The traced platforms reuse the maps file until the next exec or exit. Other tasks and blocked transfers use the procfs fallback. Run `python3 tests/latency.py --uname --runs 17` to measure aligned and cross-page outputs separately. The `/proc/version` medians were 40.838 and 40.801 µs.

A separate 31-run comparison of two bVisor ptrace builds measured `uname` at 16.625 µs before [reusing init’s address space handles](src/init_memory.blood) and 10.177 µs afterward. The corresponding medians for opening, reading and closing `/proc/version` were 41.458 and 41.477 µs.

The [supervisor](src/supervisor.blood) reuses its poll list across consecutive notifications when no timers, pending control requests or other asynchronous work need service. Every call still polls all descriptors. In 31 alternating runs before and after this change, absolute-path `stat` fell from 10.757 to 10.539 µs and `stat` on `/proc/version` from 13.002 to 12.646 µs. The `uname` medians were 9.373 and 9.330 µs. Reading `/proc/version` in the dedicated `--proc` benchmark took 38.629 and 38.626 µs. Small differences may be noise.

A repeat on 2026-12-24 used 11 alternating runs of the optimized builds with `python3 tests/latency.py --runs 11 --runsc /path/to/runsc`. The bVisor build included the ordinary pipe and socket ring reads and typed startup tracing. Concurrent integration suites and a development build competed for CPU time. These guest medians in µs describe that run only. They exclude setup and do not measure isolation.

| Operation | bVisor | runsc release-20261222.0 |
| --- | ---: | ---: |
| `getpid` | 0.935 | 8.707 |
| `uname` | 15.262 | 10.945 |
| 4 KiB pipe write and read | 3.112 | 58.171 |
| TCP socket open and close | 21.243 | 99.632 |
| File open, read and close | 21.681 | 118.296 |
| `/proc/version` open, read and close | 31.758 | 134.151 |
| Fork, exit and wait | 1389.921 | 17654.961 |
| 1 MiB tmpfs copy with `copy_file_range` | 243.364 | 625.891 |
| 4 KiB tmpfs copy via pipe with `splice` | 3.983 | 88.826 |

#### Memory replies and credential calls

A later release build used the [direct init memory writer](src/init_memory.blood) for cross-page replies on the default platform. In 21 alternating runs of `python3 tests/latency.py --uname --runs 21`, aligned `uname` took 12.297 µs versus 12.872 µs in the previous build. Cross-page writes took 21.222 µs versus 24.887 µs. A separate 21-run comparison against runsc release-20261222.0 measured 11.978 versus 3.266 µs aligned and 19.087 versus 3.127 µs across pages. Each guest checked 5,000 replies per sample after warming up. These timings predate extending the direct writer to the traced platforms.

For credentials, run `python3 tests/latency.py --identities --runs 15 --systrap`. The table reports median microseconds per Python ctypes syscall over 15 alternating runs and 3,000 calls per sample. The setters request the current identity or leave one of its fields unchanged. The last two columns add `--slow-traps` to disable the fast path in both runtimes.

| Syscall | bVisor systrap | runsc systrap | bVisor slow | runsc slow |
| --- | ---: | ---: | ---: | ---: |
| `getuid` | 1.512 | 7.521 | 44.208 | 35.745 |
| `getegid` | 1.509 | 6.574 | 39.689 | 37.933 |
| `setuid` | 1.716 | 7.011 | 40.908 | 37.388 |
| `setregid` | 2.039 | 8.887 | 40.229 | 40.088 |
| `setresuid` | 2.141 | 7.190 | 41.152 | 38.078 |

With bVisor’s former notify default the same `setuid` case measured 9.642 µs for bVisor and 7.625 µs for runsc. The [systrap shortcut](#systrap-compatibility) applies to a limited set of scalar calls. Other builds and tests shared this four-CPU host, and heavier contention substantially changed timings. The results do not establish an overall speed advantage.

### Virtual memory and syscall output

The [latency benchmark](tests/latency.py) supports `--mappings` and `--uname`. The first two columns compare optimized default builds before and after recording mapping changes for anonymous VMA names. The last two columns compare the latter build against runsc release-20261222.0 in a separate batch. Values are median microseconds per iteration from 15 alternating runs.

| Operation | Before tracking | With tracking | With tracking against runsc | runsc |
| --- | ---: | ---: | ---: | ---: |
| Map and unmap | 7.466 | 19.518 | 20.582 | 294.356 |
| Replace a mapping with `MAP_FIXED` | 5.923 | 15.511 | 15.831 | 197.669 |
| Same-size `mremap` | 1.781 | 1.569 | 1.894 | 5.202 |
| Pair of `mprotect` calls | 6.476 | 5.614 | 6.460 | 33.516 |
| Aligned `uname` | 9.994 | 10.245 | 11.928 | 13.779 |
| Cross-page `uname` | 16.282 | 16.631 | 19.802 | 4.925 |

Mapping replacement and removal now pay for notifications even in workloads that set no names. Cross-page output includes verification of the entire writable range. In a separate `--systrap` comparison, setting the current UID took 1.689 µs here and 13.931 µs in runsc. Compilation and test jobs shared the machine during these measurements. Compare within a batch and rerun on the target workload before choosing a platform.

A later optimization [reuses the read-only maps descriptor](src/init_memory.blood) on the notification platform and checks permissions on every cross-page output. In another 15-run comparison of optimized builds, aligned `uname` moved from 12.577 to 12.276 µs and cross-page `uname` from 20.737 to 14.742 µs. The corresponding separate batch against runsc measured 14.119 versus 11.921 µs aligned and 18.203 versus 13.930 µs across a page boundary. In that same comparison, a map and unmap took 22.203 versus 252.814 µs. These jobs shared the host with sanitizer tests.

### Static procfs metadata

`python3 tests/latency.py --proc --runs 21 --runsc /path/to/runsc` measures reads, `stat` and `access(R_OK)` after 20 warmups. Each value is the median of 21 averages of 2,000 operations in microseconds. Reads include open and close. Two release builds alternated in the first comparison. The second comparison paired the updated build with runsc release-20261222.0.

| Operation | Before | After | Updated build against runsc | runsc |
| --- | ---: | ---: | ---: | ---: |
| Read version | 48.907 | 52.027 | 67.135 | 33.887 |
| Read hostname | 51.741 | 49.913 | 59.087 | 32.530 |
| Read boot ID | 52.890 | 50.143 | 60.610 | 29.699 |
| Stat version | 19.543 | 13.642 | 16.415 | 5.122 |
| Stat hostname | 19.354 | 13.648 | 15.998 | 5.554 |
| Stat boot ID | 19.329 | 13.861 | 15.864 | 7.113 |
| Access version | 9.620 | 9.662 | 11.443 | 4.375 |
| Access hostname | 9.823 | 9.966 | 11.223 | 5.161 |
| Access boot ID | 9.704 | 10.227 | 11.089 | 4.232 |

[Static metadata queries](src/vfs.blood) now use the sealed backing descriptor directly, avoiding a reopen and close. Each read still opens a separate description for an independent file position and blocking mode. The change reduced median stat time by 28–30% in the first comparison. Read times varied across runs. Runsc was faster on all nine operations in the second comparison.

In a later 31-run comparison of two bVisor builds, [opening readers relative to a pinned descriptor directory](src/vfs.blood) reduced the median time to read version, hostname and boot ID from 42.001, 40.488 and 42.311 µs to 40.383, 37.686 and 38.670 µs respectively. The corresponding ptrace medians changed from 40.075, 40.547 and 40.043 µs to 39.028, 38.504 and 38.023 µs. `stat` and access times changed by at most 0.31 µs. The supervisor uses the original absolute path when its descriptor limit is below 256 or it cannot retain the directory.

A subsequent [lookup change](src/vfs.blood) lets canonical procfs names use an existing backing descriptor before alias resolution. Masked or stubbed trees, environment data and opens with resolution flags follow the full lookup. The following release measurements use `--proc --runs 25` with other integration tests running. Each pair alternated independently. The timings in µs reflect concurrent load and varied across pairs.

| Operation | Before | After | Updated build against runsc | runsc release-20261222.0 |
| --- | ---: | ---: | ---: | ---: |
| Read version | 25.301 | 26.787 | 31.650 | 85.859 |
| Read hostname | 28.287 | 25.680 | 30.113 | 88.270 |
| Read boot ID | 27.544 | 25.613 | 27.876 | 87.243 |
| Stat version | 19.426 | 19.566 | 20.188 | 20.799 |
| Stat hostname | 20.308 | 18.974 | 20.096 | 21.902 |
| Stat boot ID | 19.925 | 19.841 | 18.603 | 21.664 |
| Access version | 13.977 | 13.282 | 14.233 | 10.266 |
| Access hostname | 14.914 | 13.186 | 13.267 | 9.822 |
| Access boot ID | 15.957 | 13.382 | 13.983 | 9.209 |

The new path improved hostname and boot ID reads in the first pair. Version reads were 1.486 µs slower. In the second pair bVisor returned reads and stat results faster. Runsc won all three access checks. The difference from the earlier runsc measurements above illustrates how much host conditions can affect these comparisons.

### Repeated pathname lookups

`python3 tests/latency.py --paths --runs 21 --runsc /path/to/runsc` measures a five-byte file called `marker.txt` on a dedicated read-only root. Each sample follows 20 warmups and averages 3,000 operations. The table shows medians in microseconds. The first pair compares two release builds of bVisor before and after adding a [repeated-name check](src/vfs.blood) for direct reads and [skipping impossible synthetic filenames](src/procfs.blood) for relative paths. The second pair compares that optimized build with runsc release-20261222.0. Each pair alternated execution order. These measurements preceded the procfs link changes.

| Operation | Before | After | bVisor | runsc |
| --- | ---: | ---: | ---: | ---: |
| Open, read and close by absolute path | 17.497 | 13.534 | 13.567 | 20.913 |
| Open, read and close from working directory | 18.683 | 13.596 | 13.683 | 20.859 |
| Open, read and close relative to directory FD | 18.984 | 13.716 | 13.725 | 21.333 |
| Absolute `stat` | 10.813 | 11.027 | 10.914 | 3.967 |
| Working directory `stat` | 15.134 | 11.033 | 10.920 | 3.993 |
| Directory FD `stat` | 15.483 | 11.181 | 11.110 | 4.086 |

bVisor was faster at repeated reads and slower at metadata queries in these tests. A filename such as `marker` can match the naming rules for virtual files, so it still requires a base directory lookup for a relative path. The timings do not include startup, directory scans or cold storage.

To measure the effect of [caching multiple names](src/probe_cache.blood), run `python3 tests/latency.py --rotate --runs 15 --runsc /path/to/reference`. It cycles through one, two, 32 and 128 distinct absolute paths on the same read-only root. Each sample warms up with 256 opens and then times 4,096 open, read and close operations, checking each five-byte result.

The following medians in microseconds come from separate comparisons of release builds on 2026-12-24. Each column pair used 15 alternating runs. The first column pair compares two cache sizes on one binary, using `--dcache=256` for the first runtime with the old 64-name default on the reference. The other column pairs compare each size with runsc release-20261222.0. Load varied between comparisons, so compare within a pair.

| Files | 256 names | 64 names | 64 names | runsc | 256 names | runsc |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 13.822 | 14.234 | 13.389 | 21.430 | 15.173 | 34.687 |
| 2 | 13.542 | 14.989 | 13.448 | 20.893 | 16.280 | 31.923 |
| 32 | 13.855 | 14.120 | 13.464 | 22.516 | 16.255 | 32.934 |
| 128 | 14.219 | 18.476 | 17.350 | 22.754 | 16.298 | 34.626 |

These measurements predate the removal of the default direct filesystem worker. Run `python3 tests/latency.py --rotate --runs 15 --dcache=64 --runsc ./runb` to compare the worker with 64 cached names against direct opens on the same binary. A rotating set larger than the cache can still evict every entry before its next use.

### Packet capture overhead

Run `python3 tests/packet_capture.py --mode headers` for packet summaries, `--mode pcap` for full capture or `--mode off` for a baseline. Use `--runtime ./runb --compare /path/to/other/runb` to alternate two builds with `packetsDropped` support. Compare packet loss alongside elapsed time. A full relay queue drops capture records while the guest continues sending.

### Local TCP transfer rate

[The transfer driver](tests/transfer.py) measures a local server sending data into a bVisor guest over the sandbox TUN link with `--host-loopback`. The guest times receipt after connection setup and checks the content and byte count. With `--upload`, the guest sends a repeating byte sequence and shuts down its write side. Timing includes the server checking all bytes in order through EOF and confirming receipt. Use `--compare` with a second bVisor executable to alternate the order of paired samples.

Run `python3 tests/transfer.py --upload --compare-option=--gvisor-gro` to alternate default uploads and aggregated uploads on the same binary. For downloads use `--compare-option=--software-gso=false` without `--upload`. Add `--ipv6` to measure the other address family. Use `--streams 8 --compare-option=--num-network-channels=4` to compare aggregate throughput with one and four queues. The size applies to each stream. The benchmark verifies each payload and times the interval between the first start and last finish.

The multiqueue test used 11 runs per setting, each with eight concurrent streams of 8 MiB. The optimized x86-64 build ran alongside release and sanitizer tests. These are aggregate medians in MiB/s on this host.

| Direction | One queue | Four queues |
| --- | ---: | ---: |
| IPv4 upload | 436.69 | 639.63 |
| IPv4 download | 314.91 | 461.38 |
| IPv6 upload | 440.13 | 706.68 |
| IPv6 download | 257.20 | 383.61 |

Four queues increased aggregate throughput by 46–61% here. The test does not measure single-stream latency or compare these transfers with runsc.

This paired run used an optimized x86-64 build, one stream and 11 transfers of 32 MiB per setting. Each cell shows median MiB/s with the default settings followed by the median with the option enabled. Release and sanitizer suites were running concurrently. Load varied between pairs, so compare within a cell. These measurements cover the private TUN path on this machine only.

| Direction and option | IPv4 default / enabled | IPv6 default / enabled |
| --- | ---: | ---: |
| Upload `--gso` | 266.80 / 323.53 | 479.87 / 523.35 |
| Upload `--gvisor-gro` | 283.54 / 283.01 | 365.83 / 344.35 |
| Upload `--tx-checksum-offload` | 373.03 / 382.19 | 322.22 / 395.68 |
| Download `--rx-checksum-offload` | 195.22 / 235.78 | 170.81 / 206.40 |


The following download results compare bVisor before and after the TCP window and backpressure changes. Each entry gives two batch medians in MiB/s, 15 transfers per batch. Each row ran in the order before, after, after, before.

| Family and size | Before | After |
| --- | ---: | ---: |
| IPv4 8 MiB | 579.33, 563.50 | 663.08, 723.73 |
| IPv4 32 MiB | 670.75, 637.00 | 806.47, 847.52 |
| IPv6 8 MiB | 599.16, 639.93 | 485.91, 670.36 |
| IPv6 32 MiB | 615.45, 627.14 | 689.90, 585.93 |

IPv4 throughput improved in both batches at both sizes. The IPv6 results varied too much to show a consistent improvement. This local test omits gVisor and external network latency.

A later series measured the [receive queue](src/tcp_receive.blood), [selective acknowledgments](src/tcp_sack.blood), packet batching and [checksum](src/packet.blood) changes together. Each row shows two paired batches of 15 transfers of 32 MiB in each build, in MiB/s. The driver alternated builds for each pair and switched the starting build for the second batch.

| Transfer | Earlier relay | Updated relay |
| --- | ---: | ---: |
| IPv4 upload | 545.06, 521.75 | 649.05, 657.79 |
| IPv6 upload | 524.67, 555.03 | 704.65, 706.50 |
| IPv4 download | 819.53, 794.78 | 810.05, 877.16 |
| IPv6 download | 806.23, 716.69 | 855.67, 781.58 |

Both upload medians rose by at least 19% for each family. IPv4 downloads changed direction between batches. In a separate comparison isolating the checksum change, only IPv6 uploads improved in both batches. Those medians went from 566.99 and 554.61 to 604.36 and 666.22 MiB/s. IPv6 download medians fell from 813.11 and 728.25 to 782.80 and 721.26 MiB/s.

Two more paired comparisons used the same 32 MiB transfers and order reversal. Each cell gives the two 15-transfer medians in MiB/s. The first pair of columns compares builds before and after adding timestamps, with other changes between builds including io_uring buffer support. The second pair isolates the segment size and retransmit queue changes on the timestamp build.

| Transfer | Before timestamps | With timestamps | 16 KiB segments | 32 KiB segments |
| --- | ---: | ---: | ---: | ---: |
| IPv4 upload | 701.60, 724.21 | 753.94, 726.66 | 750.79, 729.80 | 840.13, 918.55 |
| IPv6 upload | 701.36, 696.90 | 751.20, 795.36 | 703.79, 731.44 | 958.04, 915.79 |
| IPv4 download | 943.05, 879.69 | 869.71, 860.99 | 877.36, 897.44 | 896.80, 933.28 |
| IPv6 download | 778.21, 888.46 | 842.00, 887.83 | 894.97, 713.82 | 903.97, 941.00 |

The timestamp build had lower IPv4 download medians and mixed IPv6 downloads. The larger segments improved all eight medians in the second comparison, with upload gains of 12–36%. Download gains varied widely, from about 1% to 32%. The queue retains at most 256 KiB of TCP payload per stream with either limit.

A subsequent run compared the fixed timer against the [adaptive retransmission timer](src/tcp_retransmit.blood). Both builds used 32 KiB segments. They also differed in checkpoint and socket diagnostics support. Each cell gives the two 15-transfer medians in MiB/s with the same 32 MiB workload and order reversal.

| Transfer | Fixed timer | Adaptive timer |
| --- | ---: | ---: |
| IPv4 upload | 935.33, 844.41 | 974.13, 860.05 |
| IPv6 upload | 867.82, 907.39 | 916.97, 915.52 |
| IPv4 download | 953.37, 925.25 | 932.40, 948.07 |
| IPv6 download | 936.98, 920.92 | 936.22, 896.40 |

Upload medians rose by 0.9–5.7%. Download changes ranged from −2.7% to +2.5%. With a single idle loopback connection, the relay recorded 21 voluntary context switches in a 4.05-second sample with the fixed timer and one with the adaptive timer.

### Filesystem comparisons

The same release builds also ran with `--proxy exclusive` and `--proxy shared` in [the wall-time benchmark](tests/benchmark.py). Both runtimes used `--directfs=false`, `--overlay2=none` and the same access mode on the root and binds. Each cell is the median of 30 runs in milliseconds after three warmups. These flags select comparable cache policies. The two runtimes implement file access differently.

| Workload | bVisor exclusive | runsc exclusive | bVisor shared | runsc shared |
| --- | ---: | ---: | ---: | ---: |
| `/bin/true` | 21.446 | 63.998 | 21.729 | 58.968 |
| Shell pipeline | 21.689 | 75.818 | 29.415 | 80.418 |
| 16 fork and exec operations | 45.451 | 139.599 | 132.939 | 153.960 |
| 64 shell file reads | 19.874 | 65.145 | 37.813 | 75.531 |
| 1,024 shell file reads | 47.750 | 155.189 | 271.506 | 324.020 |
| 4,096 shell file reads | 138.132 | 454.801 | 999.499 | 1114.977 |

The [in-guest measurements](tests/latency.py) below exclude startup. Add `--scan` to measure two traversals of a 1,536-file directory, calling `stat` on each entry and checking every name and size. The first scan starts with a new guest and may benefit from a warm host page cache. The repeat scan runs in the same process. The scans use medians across nine guests. The small file operation uses the same 15 guests and open, read and close loop as the table above.

| Access | bVisor file (µs) | runsc file (µs) | bVisor first scan (ms) | runsc first scan (ms) | bVisor repeat (ms) | runsc repeat (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Default | 18.257 | 23.987 | 22.36 | 94.04 | 22.32 | 28.35 |
| Exclusive | 15.951 | 24.067 | 47.54 | 303.40 | 19.45 | 227.59 |
| Shared | 265.273 | 202.045 | 314.45 | 423.70 | 299.61 | 344.74 |

Shared mode pays for path revalidation and independent open handles. Use exclusive mode only if other processes will leave the input tree unchanged.

In a separate comparison of bVisor releases before and after [indexing FUSE nodes by number](src/fuse_nodes.blood), directory listing improved more than metadata lookups. These medians in milliseconds cover 15 alternating pairs on the same 1,536-file workload. Use `--list-only` to omit the per-file `stat`.

| Access and operation | First before | First after | Repeat before | Repeat after |
| --- | ---: | ---: | ---: | ---: |
| Shared names | 3.836 | 3.430 | 3.473 | 2.909 |
| Shared names and metadata | 371.710 | 351.065 | 346.330 | 345.733 |
| Exclusive names | 4.349 | 3.763 | 0.665 | 0.645 |
| Exclusive names and metadata | 42.550 | 41.542 | 19.102 | 19.107 |

### EROFS wall time and directory scans

Both runtimes used the same read-only image per benchmark on the Linux 6.12.113 amd64 host. [The benchmark](tests/benchmark.py) builds the image once with `mkfs.erofs --quiet --all-root` outside the timed section. bVisor uses the Blood FUSE worker. Runsc release-20261222.0 uses its EROFS implementation. The table gives median and 95th percentile wall time in milliseconds for 30 runs with `--erofs` after three warmups, including startup and teardown.

| Workload | bVisor median | runsc median | bVisor p95 | runsc p95 |
| --- | ---: | ---: | ---: | ---: |
| `/bin/true` | 16.123 | 44.729 | 18.366 | 54.663 |
| Shell pipeline | 19.238 | 59.525 | 22.795 | 70.714 |
| 16 fork and exec operations | 36.714 | 109.051 | 46.098 | 144.998 |
| 64 shell file reads | 20.108 | 56.335 | 25.214 | 70.841 |
| 1,024 shell file reads | 46.524 | 116.690 | 121.627 | 172.372 |
| 4,096 shell file reads | 129.310 | 303.785 | 231.587 | 428.385 |

The [in-guest directory test](tests/latency.py) uses `--erofs --runs 25` with `--scan` for names and metadata or `--list-only` for names alone. Each pass verifies all 1,536 names. The table gives median milliseconds for each pass in the same process. The two ptrace platforms [intercept different calls](#guest-operation-latency).

| Platform and operation | bVisor first | runsc first | bVisor repeat | runsc repeat |
| --- | ---: | ---: | ---: | ---: |
| Default, list and stat | 28.583 | 13.033 | 18.482 | 10.932 |
| Default, list names | 1.677 | 0.941 | 0.626 | 0.670 |
| Ptrace, list and stat | 28.917 | 93.117 | 18.666 | 98.566 |
| Ptrace, list names | 1.798 | 1.142 | 0.648 | 0.869 |

In separate paired runs against the previous build, reusing a block of EROFS inodes within a directory reply reduced the first list-and-stat pass from 29.261 to 27.339 ms. A [shorter metadata path](src/vfs.blood) then reduced the first pass from 27.838 to 26.968 ms and the repeat pass from 18.472 to 17.649 ms. Runsc still led on both passes with default settings. Both optimizations keep the per-file notification for synthetic proc metadata.

### File I/O queue latency

Use `python3 tests/latency.py --iouring --runsc /path/to/runsc --runs 17` to time submissions from inside a guest. The [benchmark](tests/latency.py) reuses densely packed submission entries for NOP or READV of eight bytes from an anonymous memory file. The first READV test reuses one destination. The split test uses a different offset, iovec table and pair of four-byte destinations per entry. Each sample includes queue bookkeeping, a submit-and-wait call per batch and completion checks at the start and end. Each guest runs 32 warmup batches and 1,024 timed batches per case. Add `--ptrace --ring-indices` to select the ptrace platforms and use a registered ring if the runtime advertises `IORING_FEAT_REG_REG_RING`.

Median microseconds per operation over 17 runs on the Linux 6.12.113 amd64 host, alternating bVisor and runsc release-20261222.0 with default file access. Both runtimes enabled `--iouring`.

| Platform | Batch | bVisor NOP | runsc NOP | bVisor READV | runsc READV | bVisor split | runsc split |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Default | 1 | 22.588 | 10.131 | 35.123 | 11.984 | 37.134 | 12.478 |
| Default | 8 | 2.799 | 1.391 | 5.600 | 2.537 | 5.798 | 3.347 |
| Default | 32 | 0.711 | 0.467 | 1.686 | 1.800 | 1.918 | 3.475 |
| Ptrace | 1 | 17.957 | 49.119 | 31.826 | 51.570 | 32.885 | 53.209 |
| Ptrace | 8 | 2.259 | 6.115 | 5.104 | 7.637 | 5.284 | 8.688 |
| Ptrace | 32 | 0.585 | 1.552 | 1.541 | 2.602 | 1.745 | 3.626 |

With default settings bVisor took 6% less time per operation for 32 reads to one destination and 45% less for the split case. Runsc was faster in the other seven cases. With `--ptrace --ring-indices` bVisor led in all nine. The [ptrace platforms intercept different calls](#guest-operation-latency). Only bVisor advertised registered rings in that comparison.

Two later comparisons used 25 alternating runs per build while other tests ran on the same machine. [Publishing the SQ head and CQ tail together](src/uring_links.blood) changed the default eight-NOP median from 3.607 to 3.301 µs per operation. A single NOP changed from 25.241 to 25.210 µs. With ptrace and registered indices those medians fell from 2.850 to 2.426 and from 22.091 to 21.051 µs. In the second comparison, [fixed-size file metadata](src/namespace.blood) and [mount metadata](src/confinement.blood) reduced default single READV from 35.869 to 34.454 µs and eight-entry READV from 5.050 to 4.651 µs. The split 32-entry median rose from 1.717 to 1.741 µs.

A 25-run comparison of bVisor releases before and after [combining output copies within one READV](src/aio_files.blood) and [reusing the ring creator's maps descriptor](src/uring_read_output.blood) measured 5.369 and 4.618 µs per operation at eight entries with the default platform. With ptrace and registered indices the same test went from 4.993 to 4.251 µs. At 32 entries the respective pairs were 1.591 and 1.414 µs, and 1.496 and 1.315 µs. Single-entry repeated-offset READV changed by less than 1% on either platform.

A separate 21-run comparison of two bVisor release builds measured [poll list reuse for idle queues](src/supervisor.blood). Single NOP and READV medians went from 21.237 to 20.778 µs and from 33.881 to 33.068 µs on the default platform. With ptrace and registered indices, they went from 17.528 to 17.232 µs and from 31.307 to 30.775 µs. All 18 medians fell by less than 3%. These changes are small enough that noise could account for them.

An alternating comparison over 25 runs measured the effect of [reading small submission arrays with the ring header](src/uring.blood), reducing temporary allocations for counters and descriptor metadata and using the batch path for a single NOP. Default NOP latency fell from 22.969 to 21.559 µs at one entry and from 0.749 to 0.703 µs at 32 entries. With ptrace and registered indices, it fell from 19.412 to 18.261 µs and from 0.642 to 0.596 µs. The 32-entry repeated-offset READV changed from 1.680 to 1.658 µs by default and from 1.587 to 1.584 µs with ptrace. These pairs compare two bVisor release builds. Small differences may be noise.

In a separate 15-run comparison with the preceding bVisor build, combining overlapping file ranges reduced the 32-entry repeated-offset median from 3.909 to 1.853 µs on the default platform. The split case rose from 2.080 to 2.317 µs. With ptrace and [registered indices](src/uring_indices.blood), the repeated-offset median fell from 7.567 to 1.681 µs and the split case fell from 10.582 to 1.998 µs. The ptrace measurements include both changes. Sample times vary with host conditions, so compare builds within the same alternating run.

In an earlier 15-run comparison, [batching output copies](src/uring_read_output.blood), reusing the init pidfd and combining consecutive file ranges brought the 32-entry split median from 9.653 to 1.813 µs. The repeated-offset workload in those builds performed a separate positional read per entry. Its median fell from 6.829 to 3.205 µs. At one entry, the split and repeated-offset medians fell from 53.355 to 35.985 µs and from 50.423 to 34.279 µs respectively. These measurements cover all three changes together.

A separate 15-run comparison of bVisor builds before and after [batching the vector tables](src/uring_readv.blood) measured 9.054 and 6.913 µs for READV with 32 entries, and 12.049 and 9.903 µs for the split case. At one entry, the corresponding pairs were 50.430 and 50.899 µs, and 53.787 and 53.505 µs.

### Multishot pipe read latency

`python3 tests/latency.py --multishot --runs 25 --runtime ./runb --runsc ./prior-build` compares two builds on a prefilled byte-stream pipe. The [guest](tests/ring_read_benchmark.py) times one READ_MULTISHOT submission through the return of GETEVENTS. It checks every result, buffer ID and payload outside the timed interval. Each run includes 12 warmups and 128 measured submissions per row. These are medians per read from alternating optimized builds on 2026-12-24, with integration tests running concurrently.

| Payload | Reads per submission | Reused staging pipe and batched completions | Previous Blood build |
| --- | ---: | ---: | ---: |
| 64 B | 1 | 287.14 µs | 318.23 µs |
| 64 B | 8 | 51.38 µs | 69.28 µs |
| 64 B | 32 | 26.57 µs | 46.05 µs |
| 1 KiB | 4 | 81.17 µs | 106.75 µs |

The [read loop](src/uring_read_multishot.blood) drains its private pipe after each transfer and can reuse it for the next ready buffer. It also publishes several completion records with one tail update. Upstream `runsc release-20261222.0` returned EINVAL on PROVIDE_BUFFERS before the measurement, so no gVisor timing is available.

### UDP receive queue latency

Run `python3 tests/latency.py --udp --runs 25 --runsc /path/to/reference`. Add `--ptrace` to select that platform in both runtimes. The [guest](tests/ring_udp_benchmark.py) sends 64-byte datagrams over IPv4 loopback and times 256 receive calls to `io_uring_enter` after 16 warmups. Each call consumes one or eight packets. RECVMSG checks the source address and TTL. Multishot uses eight provided buffers and includes the final ENOBUFS completion. Packet generation, sending, buffer provisioning and checking results are outside the timer.

Runsc release-20261222.0 returned EINVAL on UDP RECV. The table compares two bVisor release builds in 25 alternating runs per platform, before and after [reusing receive storage](src/uring_udp_scratch.blood), [gathering guest writes](src/uring_udp_output.blood) and reducing socket metadata overhead. Values are median microseconds per packet.

| Operation | Bytes per slot | Default before | Default after | Ptrace before | Ptrace after |
| --- | ---: | ---: | ---: | ---: | ---: |
| RECV × 8 | 128 | 18.687 | 12.763 | 19.177 | 12.801 |
| RECVMSG × 1 | 128 | 56.820 | 40.566 | 57.038 | 40.899 |
| RECVMSG × 8 | 128 | 31.628 | 19.914 | 33.569 | 20.766 |
| Multishot RECVMSG × 8 | 128 | 12.507 | 8.437 | 13.152 | 8.905 |
| RECV × 8 | 65,536 | 21.147 | 15.225 | 22.486 | 16.300 |
| RECVMSG × 1 | 65,536 | 62.220 | 43.835 | 65.694 | 45.266 |
| RECVMSG × 8 | 65,536 | 37.187 | 22.489 | 38.767 | 22.387 |
| Multishot RECVMSG × 8 | 65,536 | 17.656 | 11.006 | 17.919 | 10.805 |

### TCP receive queue latency

Run `python3 tests/latency.py --tcp --runs 21 --runsc /path/to/reference` with and without `--ptrace`. The [guest](tests/ring_tcp_benchmark.py) queues a full batch on IPv4 loopback, checks it with `MSG_WAITALL | MSG_PEEK` and times one `io_uring_enter`. It checks each completion, the socket nonempty flag and every byte after the timer stops. RECVMSG uses two equal vectors per receive. The guest measures 192 calls after 12 warmups.

Runsc release-20261222.0 returned EINVAL on the first TCP RECV. The table compares two release builds of bVisor in 21 alternating runs per platform. Values are median microseconds per receive before and after [keeping a socket reference across submissions in one call](src/uring_tcp.blood). The runtime checks each descriptor against that reference before reuse. Batches of eight and 32 improved in every comparison. Single receives took 4 to 11 µs longer.

| Operation | Bytes per receive | Default before | Default after | Ptrace before | Ptrace after |
| --- | ---: | ---: | ---: | ---: | ---: |
| RECV × 1 | 64 | 128.656 | 136.955 | 128.483 | 134.284 |
| RECVMSG × 1 | 64 | 137.619 | 141.558 | 140.055 | 150.874 |
| RECV × 8 | 64 | 79.152 | 25.757 | 73.682 | 25.089 |
| RECVMSG × 8 | 64 | 84.094 | 33.961 | 85.426 | 31.085 |
| RECV × 32 | 64 | 68.042 | 14.699 | 67.312 | 13.485 |
| RECVMSG × 32 | 64 | 77.776 | 21.779 | 76.791 | 20.264 |
| RECV × 8 | 4,096 | 83.704 | 29.097 | 77.723 | 29.307 |
| RECVMSG × 8 | 4,096 | 93.595 | 40.366 | 100.669 | 39.126 |
