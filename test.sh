#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

if [ ! -f lib/lean-sphincs/evm/src/LeanSphincs.sol ]; then
    git submodule update --init --depth 1
fi

forge fmt --check
forge build --sizes
forge test -vv
