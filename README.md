# bVisor

**A sandbox written in blood 🩸**

bVisor is an experimental Linux/amd64 runtime written in [Blood](https://github.com/anomalyco/blood) based on [gVisor](https://gvisor.dev) with a focus on performance.

> [!WARNING]
> **bVisor shares the host kernel.** [Default protections](SECURITY.md#default-protections) apply to Docker and standalone containers. Isolation is experimental and unaudited. Use trusted bundles and keep hostile workloads behind a separate isolation boundary.

## Performance

Each time is the [median of 30 runs](ARCHITECTURE.md#three-way-runtime-comparison) from launch through teardown, measured December 28, 2026. Lower is better.

| Workload | bVisor | gVisor | runc |
| --- | ---: | ---: | ---: |
| Run `/bin/true` | **20.7 ms** | 51.9 ms | 48.6 ms |
| Shell pipeline | **24.6 ms** | 63.7 ms | 51.5 ms |
| Launch 16 processes | **51.5 ms** | 106.3 ms | 58.8 ms |
| Open and read a file 4,096 times | 0.26 s | 0.34 s | **0.10 s** |
| Start a Node.js server and serve one JSON response | 139.6 ms | 169.2 ms | **115.4 ms** |
| Serve 1,024 Node.js HTTP requests over 16 connections | 0.86 s | 1.03 s | **0.43 s** |
| Edit TypeScript and request completions 64 times | 3.20 s | 2.88 s | **1.71 s** |
| Read and hash 128 MiB on JuiceFS (host FUSE) | **0.54 s** | 0.79 s | 0.57 s |
| Clone a 128 MiB Git repo locally | 5.48 s | 4.91 s | **1.92 s** |

All three runtimes used the same host and OCI bundle for each workload. They offer different levels of isolation. These are standalone runs. Docker starts with full descriptor tracking.

In a separate [cold build of the Blood 0.0.25 compiler](ARCHITECTURE.md#blood-compiler-build), bVisor took **5 min 37 s**, gVisor took 6 min 40 s and runc took 5 min 10 s. Each time reflects one verified build.

With [JuiceFS running inside bVisor](ARCHITECTURE.md#guest-fuse), reading and hashing 128 MiB took a median of **0.95 s** over five fresh mounts. This separate test excludes startup and mounting.

## Install

Use a [compatible Linux host](ARCHITECTURE.md#build-and-try-it) with an x86-64-v3 CPU, Linux 6.11+, Landlock ABI 5+, unprivileged user namespaces and cgroup v2. The default [systrap backend](ARCHITECTURE.md#process-creation) needs permission to trace its own children. It runs without KVM. Run as a regular user with a systemd user manager or [delegate CPU, memory and PID controllers](ARCHITECTURE.md#resources-and-inspection).

```sh
curl -fsSL https://raw.githubusercontent.com/mikesoylu/bvisor/main/install.sh | bash
export PATH="$HOME/.local/bin:$PATH"
runb --version
```

The [installer](install.sh) checks the SHA-256 checksum and build ID. It defaults to the latest stable release from `main`. For a prerelease from `dev`, use `bash -s -- --dev` after the pipe. Add `--commit FULL_SHA` to pin a release. See [installation options](ARCHITECTURE.md#release-channels) for private repositories and custom paths.

## Try it

```sh
runb do /bin/sh -c 'echo "PID $$ on $(uname -r)"'
# PID 1 on 6.1.0-bvisor

runb --strace --strace-syscalls=uname do /bin/uname -r
runb run --bundle ./my-oci-bundle demo
```

`do` uses the host’s system tools read-only. `run` uses your own bundle. To build from source, install [Blood](https://github.com/anomalyco/blood#get-started) 0.0.25 and run `make` to produce `./runb`.

## Run Docker inside bVisor

[Boot systemd and Docker](SYSTEM_CONTAINERS.md) as a regular user with a dedicated Linux rootfs and subordinate IDs. Each nested Docker workload gets its own [namespaces and resource limits](SECURITY.md#rootless-system-containers). Keep control of the Docker API and give each tenant separate storage.

## Use with Docker

On Linux with cgroup v2, put the shim on the Docker service’s PATH.

```sh
sudo install -m 0755 "$(command -v runb)" /usr/local/bin/runb
sudo ln -sfn /usr/local/bin/runb /usr/local/bin/containerd-shim-runb-v1
```

**Root filesystem changes disappear when the container stops.** Keep data in a named volume or an explicit bind mount. Docker copy and export tools can miss changes in the [private memory layer](ARCHITECTURE.md#filesystem-snapshots).

Prefer rootless Docker. With a rootful engine, [guest IDs 0–65535 match host IDs](SECURITY.md#docker-credentials). External binds map only UID and GID zero. Use named volumes for non-root ownership. Only mount data the workload may access, including on read-only binds.

Choose the engine you use. `--default` makes runb the default for new containers on that engine. Omit it to [select runb per container](ARCHITECTURE.md#docker-configuration).

**Rootful Docker**

```sh
sudo mkdir -p /etc/docker
sudo /usr/local/bin/runb install --shim --default
sudo systemctl reload docker
```

**Rootless Docker**

```sh
config="${XDG_CONFIG_HOME:-$HOME/.config}/docker"
mkdir -p "$config"
/usr/local/bin/runb install --shim --default --config_file "$config/daemon.json"
systemctl --user reload docker
```

With runb as your default, try an interactive shell.

```sh
docker run --rm alpine uname -r
# 6.1.0-bvisor
docker run --rm -it alpine /bin/sh
```

[Architecture](ARCHITECTURE.md) · [OCI walkthrough](ARCHITECTURE.md#oci-lifecycle) · [containerd](ARCHITECTURE.md#containerd-shim) · [Compatibility](COMPATIBILITY.md) · [Benchmarks](ARCHITECTURE.md#three-way-runtime-comparison)
