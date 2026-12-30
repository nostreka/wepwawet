#!/usr/bin/env bash
set -euo pipefail

log() {
  printf '[setup-worktree] %s\n' "$*"
}

need() {
  command -v "$1" >/dev/null 2>&1 || {
    printf '[setup-worktree] missing required command: %s\n' "$1" >&2
    exit 1
  }
}

need git
need go

repo_root=$(git rev-parse --show-toplevel)
cd "$repo_root"

log "Downloading modules with $(go env GOVERSION)"
go mod download

log "Worktree is ready"
