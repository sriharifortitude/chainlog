#!/usr/bin/env bash
# Prints the README's demo: each command, then what it prints. Run from the repository root.
# The README embeds this output, and CI diffs the two.
set -u
cd "$(dirname "$0")/.."
bin=${CHAINLOG:-./bin/chainlog}

run() {
  echo "\$ chainlog $*"
  "$bin" "$@" | tr -d '\r'
  echo
}

run verify testdata/audit.log
run verify testdata/tampered.log
run verify testdata/truncated.log
run verify testdata/truncated.log --head testdata/head.json --pub testdata/pub.json
run verify testdata/rewritten.log
run verify testdata/rewritten.log --head testdata/head.json --pub testdata/pub.json
run verify testdata/audit.log --head testdata/head.json --pub testdata/pub.json
