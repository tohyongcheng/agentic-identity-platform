#!/bin/sh
# Local dev: build and run in local (laptop) mode.
set -e
export PATH="$HOME/.local/go/bin:$PATH"
go build -o /tmp/aip-server ./cmd/server
AIP_DATA_DIR=${AIP_DATA_DIR:-/tmp/aip-data} AIP_DEV_LOGIN=true /tmp/aip-server --mode=local --addr=127.0.0.1:8080
