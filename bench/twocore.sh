#!/usr/bin/env bash
# Runs the 52-card numbers inside a container limited to 2 CPUs and 4 GB, the
# shape of a small validator machine: bench/twocore.sh
# The CPU is still this machine's, so a cloud vCPU will be slower per core.
set -euo pipefail
cd "$(dirname "$0")/.."
GOV=$(go env GOVERSION | sed 's/^go//')
docker run --rm --cpuset-cpus=0,1 --memory=4g --memory-swap=4g \
  -v "$PWD":/src:ro -v "$(go env GOMODCACHE)":/go/pkg/mod:ro -w /src \
  -e GOCACHE=/tmp/gocache -e ZK_N=52 -e ZK_SIZES=52 \
  "golang:${GOV}" sh -c 'nproc; go test -count=1 -run "FullDeck|Sizes" -v -timeout 60m . 2>&1 | grep -v -E "INF|DBG"'
