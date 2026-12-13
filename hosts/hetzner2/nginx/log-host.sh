#!/usr/bin/env bash
# Runs log-host.ps1 on hetzner2: adds "$host" to NGINX's access log format and reloads NGINX.
# Usage: ./log-host.sh [ssh-host]   (default: hetzner2-vm from ~/.ssh/config)
set -euo pipefail
host="${1:-hetzner2-vm}"
here="$(cd "$(dirname "$0")" && pwd)"
remote="log-host-$$.ps1"

scp -q "$here/log-host.ps1" "$host:$remote"
trap 'ssh "$host" "del $remote" >/dev/null 2>&1 || true' EXIT
ssh "$host" "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $remote"
