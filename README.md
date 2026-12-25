# bVisor

**A sandbox written in blood 🩸**

bVisor is an experimental Linux/amd64 runtime written in [Blood](https://github.com/anomalyco/blood) based on [gVisor](https://gvisor.dev) with a focus on performance.

> [!WARNING]
> **Use trusted workloads and bundles only.** Most guest syscalls run directly on Linux. bVisor offers less isolation than gVisor. Read the [security model](SECURITY.md) before running a container.

## Performance

Median time from launch through teardown. Lower is better.

| Workload | bVisor | gVisor | runc |
| --- | ---: | ---: | ---: |
| Run `/bin/true` | **12.8 ms** | 49.7 ms | 47.9 ms |
| Shell pipeline | **14.8 ms** | 65.3 ms | 51.6 ms |
| Launch 16 processes | **30.5 ms** | 110.1 ms | 61.0 ms |
| Read a file 4,096 times | 119.0 ms | 339.4 ms | **104.4 ms** |
| Clone a 128 MiB Git repo locally | 2.11 s | 6.44 s | **2.00 s** |

[30 runs per workload](ARCHITECTURE.md#three-way-runtime-comparison) on the same host and OCI bundle. The runtimes offer different levels of isolation.

## Install

Use a [compatible Linux host](ARCHITECTURE.md#build-and-try-it) with an x86-64-v3 CPU, Linux 6.11+, Landlock ABI 5+, and unprivileged user namespaces. Run as a regular user.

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

`do` uses the host’s system tools read-only. `run` uses your own bundle. To build from source, install [Blood](https://github.com/anomalyco/blood#get-started) 0.0.19 and run `make` to produce `./runb`.

## Use with Docker

On Linux with cgroup v2, put the shim on the Docker service’s PATH.

```sh
sudo install -m 0755 "$(command -v runb)" /usr/local/bin/runb
sudo ln -sfn /usr/local/bin/runb /usr/local/bin/containerd-shim-runb-v1
```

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
