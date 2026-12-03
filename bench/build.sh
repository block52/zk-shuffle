#!/usr/bin/env bash
# Builds what the browser benchmark serves: the prover as WebAssembly, Go's
# loader script, and a local (NOT for production) set of keys.
set -euo pipefail
cd "$(dirname "$0")/.."
GOOS=js GOARCH=wasm go build -o bench/web/zk.wasm ./cmd/zkwasm
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" bench/web/
go run ./cmd/zkkeys bench/web/keys 2>&1 | grep -v -E "INF|DBG"
ls -la bench/web/zk.wasm
