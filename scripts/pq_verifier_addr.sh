#!/bin/bash
# Computes the EIP-7997 CREATE2 deployment address for the vendored leanXMSS
# verifier initcode (bytecode/lean-xmss/leanxmss_initcode.hex) and a salt
# (default: DEFAULT_SALT below).
#
# Usage:
#   ./scripts/pq_verifier_addr.sh                    # print address for the default salt
#   ./scripts/pq_verifier_addr.sh <salt> [initcode]  # print address for custom salt/file
#   ./scripts/pq_verifier_addr.sh --check            # verify address wired in repo matches
#
# Requires `cast` (Foundry).
set -euo pipefail
cd "$(dirname "$0")/.."

# EIP-7997 deterministic CREATE2 factory address (see src/factory/main.eas).
FACTORY=0x4e59b44847b379578588920cA78FbF26c0B4956C
DEFAULT_SALT=0x80b0e210f005a2085baffaeb01bf4d006201513bdac27833497338d1699eb17c
DEFAULT_INITCODE=bytecode/lean-xmss/leanxmss_initcode.hex

compute_addr() {
  local salt_input=$1 initcode_file=$2
  local salt_hex initcode_hex init_hash raw_hash addr
  salt_hex=$(cast to-uint256 "$salt_input")
  initcode_hex=$(tr -d ' \t\r\n' < "$initcode_file")
  initcode_hex=${initcode_hex#0x}
  init_hash=$(cast keccak "0x${initcode_hex}")
  raw_hash=$(cast keccak "0xff${FACTORY#0x}${salt_hex#0x}${init_hash#0x}")
  addr="0x${raw_hash:26:40}"
  cast to-check-sum-address "$addr"
}

if [ "${1:-}" = "--check" ]; then
  expected=$(compute_addr "$DEFAULT_SALT" "$DEFAULT_INITCODE")
  expected_lower=$(echo "$expected" | tr 'A-F' 'a-f')

  check_file() {
    local file=$1 got=$2
    local got_lower
    got_lower=$(echo "$got" | tr 'A-F' 'a-f')
    if [ "$got_lower" != "$expected_lower" ]; then
      echo "FAIL: $file has $got, expected $expected (EIP-7997 salt=$DEFAULT_SALT)" >&2
      exit 1
    fi
  }

  eas_addr=$(sed -n 's/^#define VERIFIER = address(\(0x[0-9a-fA-F]\{40\}\)).*/\1/p' src/common/pq_pop.eas)
  sol_addr=$(sed -n 's/^address constant verifier_addr = \(0x[0-9a-fA-F]\{40\}\);.*/\1/p' test/PQRegistration.t.sol)
  sh_addr=$(sed -n 's/^verifier=\(0x[0-9a-fA-F]\{40\}\).*/\1/p' scripts/pq_chain_id.sh)

  check_file src/common/pq_pop.eas "$eas_addr"
  check_file test/PQRegistration.t.sol "$sol_addr"
  check_file scripts/pq_chain_id.sh "$sh_addr"

  echo "ok: $expected (EIP-7997 salt=$DEFAULT_SALT)"
  exit 0
fi

salt=${1:-$DEFAULT_SALT}
initcode=${2:-$DEFAULT_INITCODE}
compute_addr "$salt" "$initcode"
