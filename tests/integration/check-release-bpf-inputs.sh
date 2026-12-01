#!/usr/bin/env bash
# Release builds consume the committed bpf2go bindings and objects as-is.
set -euo pipefail
expected_revision="${1:?expected checkout commit is required}"
if [[ "$(git rev-parse HEAD)" != "$expected_revision" ]]; then
  echo 'BPF outcome checkout does not match the requested revision' >&2
  exit 1
fi

# Include staged, unstaged, untracked and ignored files. A new ignored ELF or
# generated Go binding can become a build input without appearing in git diff.
changes="$(git status --porcelain=v1 --untracked-files=all --ignored -- internal/ebpf)"
if [[ -n "$changes" ]]; then
  echo 'BPF outcome inputs differ from the release checkout:' >&2
  printf '%s\n' "$changes" >&2
  exit 1
fi
