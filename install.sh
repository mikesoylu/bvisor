#!/usr/bin/env bash
# Keep all work inside main so a truncated pipe cannot start an installation.
set -euo pipefail

repo=mikesoylu/bvisor
asset=runb-linux-amd64

die() {
    printf 'runb: %s\n' "$*" >&2
    exit 1
}

usage() {
    cat <<'EOF'
Usage: bash install.sh [--dev] [--commit FULL_SHA] [--dir PATH] [--gh]

Install the latest stable runb into ~/.local/bin.
  --dev           Select the dev prerelease channel (requires Python 3).
  --commit SHA    Pin a published commit on the selected channel.
  --dir PATH      Set the destination directory (or BVISOR_INSTALL_DIR).
  --gh            Download using an authenticated GitHub CLI.
EOF
}

fetch() {
    curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 "$1" -o "$2"
}

# The releases API can list older commits first after a history rewrite.
# Compare publication times across all pages, breaking ties by release ID.
latest_dev() {
    local page=1 endpoint tag
    command -v python3 >/dev/null || die 'Python 3 is needed to find the latest dev release'
    while true; do
        endpoint="repos/$repo/releases?per_page=100&page=$page"
        if ((use_gh)); then
            gh api "$endpoint" > "$stage/releases.json" || return 1
        else
            fetch "https://api.github.com/$endpoint" "$stage/releases.json" || return 1
        fi
        tag=$(python3 - "$stage/releases.json" "$stage/newest.json" <<'PY'
import json, re, sys
from pathlib import Path

with open(sys.argv[1]) as f:
    releases = json.load(f)
if not isinstance(releases, list):
    sys.exit("Unexpected GitHub release listing")
saved = Path(sys.argv[2])
newest = json.loads(saved.read_text()) if saved.exists() else None
for item in releases:
    if item["prerelease"] and not item["draft"] and re.fullmatch(r"dev-[0-9a-f]{40}", item["tag_name"]):
        candidate = [item["published_at"], item["id"], item["tag_name"]]
        if newest is None or candidate > newest:
            newest = candidate
if len(releases) == 100:
    saved.write_text(json.dumps(newest))
elif newest is not None:
    print(newest[2])
else:
    sys.exit("No published dev release found")
PY
        ) || return 1
        if [[ -n $tag ]]; then
            printf '%s\n' "$tag"
            return
        fi
        page=$((page + 1))
    done
}

main() {
    local channel=main commit='' tag='' use_gh=0 dest=${BVISOR_INSTALL_DIR:-}
    local url checksum actual version build
    while (($#)); do
        case $1 in
            --dev) channel=dev ;;
            --gh) use_gh=1 ;;
            --commit)
                [[ ${2:-} =~ ^[0-9a-f]{40}$ ]] || die 'expected a full lowercase Git commit SHA'
                commit=$2
                shift ;;
            --dir)
                [[ -n ${2:-} ]] || die '--dir requires a directory'
                dest=$2
                shift ;;
            -h|--help) usage; return ;;
            *) die "unknown argument $1 (see --help)" ;;
        esac
        shift
    done
    [[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || die 'runb requires Linux on x86-64'
    if ((use_gh)); then
        command -v gh >/dev/null || die '--gh requires the GitHub CLI'
    else
        command -v curl >/dev/null || die 'install curl or use --gh'
    fi
    command -v sha256sum >/dev/null || die 'sha256sum is required'
    dest=${dest:-${HOME:?set HOME or pass --dir}/.local/bin}
    mkdir -p -- "$dest"
    stage=$(mktemp -d -- "$dest/.runb.XXXXXXXX")
    trap 'rm -rf -- "$stage"' EXIT

    if [[ -n $commit ]]; then
        tag="$channel-$commit"
    elif [[ $channel == dev ]]; then
        tag=$(latest_dev) || die 'could not select a dev release'
    fi
    if ((use_gh)); then
        gh release download ${tag:+"$tag"} --repo "$repo" --dir "$stage" \
            --pattern "$asset" --pattern "$asset.sha256"
    else
        url="https://github.com/$repo/releases/latest/download"
        if [[ -n $tag ]]; then url="https://github.com/$repo/releases/download/$tag"; fi
        fetch "$url/$asset" "$stage/$asset"
        fetch "$url/$asset.sha256" "$stage/$asset.sha256"
    fi

    # Never interpret a downloaded checksum as a list of local paths.
    checksum=$(cat -- "$stage/$asset.sha256")
    actual=$(sha256sum < "$stage/$asset")
    [[ $checksum == "${actual%% *}  $asset" ]] || die 'SHA-256 mismatch, installation unchanged'
    chmod 755 "$stage/$asset"
    version=$("$stage/$asset" --version) || die 'the downloaded binary cannot run on this host'
    build=$(printf '%s\n' "$version" | sed -n 's/^build: //p')
    [[ $build =~ ^(main|dev)-[0-9a-f]{40}$ && $build == "$channel-"* ]] || die 'unexpected build channel'
    [[ -z $tag || $build == "$tag" ]] || die 'unexpected build commit'

    # Staging under the destination keeps the final rename on one filesystem.
    mv -fT -- "$stage/$asset" "$dest/runb"
    printf 'Installed %s/runb (%s)\n' "$dest" "$build"
    case ":$PATH:" in
        *":$dest:"*) ;;
        *) printf "Add runb to your PATH with\n  export PATH=%q:\$PATH\n" "$dest" ;;
    esac
}

main "$@"
