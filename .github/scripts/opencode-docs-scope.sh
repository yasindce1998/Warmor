#!/usr/bin/env bash
# Validate a staged patch (--cached) or the complete pilot branch (<base>...HEAD).
set -euo pipefail

if ! git diff --quiet "$@" -- . \
    ':(exclude)README.md' ':(exclude)BUILD.md' ':(exclude)GETTING_STARTED.md' \
    ':(exclude,glob)docs/**/*.md' ||
    ! git diff --quiet "$@" -- ':(glob)**/AGENTS.md' ':(glob)**/CLAUDE.md'; then
  echo '::error::Changes outside the documentation pilot are not allowed.'
  exit 1
fi

if [[ -n "$(git diff --summary --no-renames "$@")" ]] ||
    [[ "$(git diff --numstat --no-renames "$@")" =~ (^|$'\n')-$'\t'-$'\t' ]]; then
  echo '::error::The documentation pilot permits text edits to existing files only.'
  exit 1
fi

# A symlink target is also a text diff. Require ordinary files on both sides.
raw_diff=$(git diff --raw --no-renames "$@" --)
if [[ -n "$raw_diff" ]] && grep -Ev '^:100(644|755) 100(644|755) ' <<< "$raw_diff" > /dev/null; then
  echo '::error::The documentation pilot cannot change symlinks or other special files.'
  exit 1
fi
