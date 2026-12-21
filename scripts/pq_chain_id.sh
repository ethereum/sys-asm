#!/bin/bash
# Checks that the EIP-8483 contracts hash the chain id as a 32-byte word, on a
# chain whose id doesn't fit in 8 bytes.
#
#     ./scripts/pq_chain_id.sh
#
# A proof of possession signs the chain id as a 32-byte word (m0 in the
# verifier ABI at calldata offset 0xe4). The tests of test/PQRegistration.t.sol
# can't run on a chain with an id of 2^64 or more, since forge doesn't take
# one, and geth's `evm` does. This script runs each contract on a chain whose
# 32-byte id ends with the 8-byte id `narrow`, with a minimal mock verifier at
# VERIFIER that returns 1 iff m0 (calldataload(0xe4)) matches an expected hash:
#
#  - With expected_m0(wide), the contract must accept and queue the request.
#  - With expected_m0(narrow), the contract must revert (catching any contract
#    that truncates chainid to 8 bytes).
#
# It needs jq, bc, and cast (Foundry). It runs the `evm` of the EVM variable,
# or else installs geth's in bin/, which needs Go.
set -euo pipefail
cd "$(dirname "$0")/.."

EVM_VERSION=${EVM_VERSION:-1.17.11}
if [ -z "${EVM:-}" ]; then
  EVM=bin/evm-$EVM_VERSION
  if ! test -x "$EVM"; then
    echo "evm could not be found, installing..."
    env "GOBIN=$PWD/bin" go install "github.com/ethereum/go-ethereum/cmd/evm@v$EVM_VERSION"
    mv bin/evm "$EVM"
  fi
fi

sender=0x00000000000000000000000000000000000000f1
# The address that `evm run` puts the code at.
receiver=0x0000000000000000000000007265636569766572
verifier=0xF6CC809047689a1aDf3cee4F53D6F1aA980c8483
tail_slot=0x0000000000000000000000000000000000000000000000000000000000000003

# Two chain ids: narrow fits in 8 bytes; wide is 32 bytes ending with narrow.
narrow=0000000000000000000000000000000000000000000000008102030405060708
wide=112233445566778899aabbccddeeff0011223344556677888102030405060708

# Deterministic request fields: bls_pubkey (48B), xmss_pubkey (40B), validator
# unsigned pq_data (40B), sweep_threshold (2B BE), and 2264B signature starting
# with 4-byte big-endian leaf index 0x04030201 (04030201).
bls_pubkey=101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
xmss_pubkey=13bb18d4663ae8bc58922b2bcf11cff836e39612d7e6afff441b6fdebfc11cc6d2ba243268311bd9
extra_pq=a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8
sweep_threshold=1234
sig="04030201$(printf 'ab%.0s' $(seq 1 2260))"

validator_pop_domain=$(cast keccak "leanXMSS validator registration proof of possession v1")
builder_pop_domain=$(cast keccak "leanXMSS builder registration proof of possession v1")

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fail() {
  echo "FAIL: $*"
  exit 1
}

chain=$(echo "ibase=16; $(echo "$wide" | tr a-f A-F)" | BC_LINE_LENGTH=0 bc)

# Build minimal verifier bytecode:
#   PUSH1 0xe4; CALLDATALOAD; PUSH32 <expected_m0>; EQ; PUSH0; MSTORE; PUSH1 0x20; PUSH0; RETURN
make_genesis() {
  local expected_m0=${1#0x}
  local verifier_code="0x60e4357f${expected_m0}145f5260205ff3"
  cat > "$tmp/genesis.json" <<EOF
{
  "config": {
    "chainId": $chain,
    "homesteadBlock": 0, "eip150Block": 0, "eip155Block": 0, "eip158Block": 0,
    "byzantiumBlock": 0, "constantinopleBlock": 0, "petersburgBlock": 0,
    "istanbulBlock": 0, "berlinBlock": 0, "londonBlock": 0,
    "mergeNetsplitBlock": 0, "terminalTotalDifficulty": 0,
    "shanghaiTime": 0, "cancunTime": 0, "pragueTime": 0,
    "blobSchedule": {
      "cancun": { "target": 3, "max": 6, "baseFeeUpdateFraction": 3338477 },
      "prague": { "target": 6, "max": 9, "baseFeeUpdateFraction": 5007716 }
    }
  },
  "alloc": {
    "$sender": { "balance": "0xde0b6b3a7640000" },
    "$verifier": { "balance": "0x0", "code": "$verifier_code" }
  },
  "difficulty": "0x0",
  "gasLimit": "0x1c9c380"
}
EOF
}

# run sends a request to a contract with the fixed registration fee (0.0005 ETH)
# against a mock verifier expecting `expected_m0`.
run() {
  local role=$1 expected_m0=$2
  make_genesis "$expected_m0"
  if [ "$role" = validator ]; then
    printf '0x%s%s%s%s%s\n' "$bls_pubkey" "$xmss_pubkey" "$extra_pq" "$sweep_threshold" "$sig" > "$tmp/request.hex"
  else
    printf '0x%s%s%s\n' "$bls_pubkey" "$xmss_pubkey" "$sig" > "$tmp/request.hex"
  fi

  "$EVM" run --prestate "$tmp/genesis.json" \
    --codefile "bytecode/pq_${role}_registrations/main.hex" \
    --inputfile "$tmp/request.hex" --value 500000000000000 --sender "$sender" \
    --gas 10000000 --dump > "$tmp/out" 2> "$tmp/log" || true
  grep "error:" "$tmp/out" > "$tmp/error" || true
  grep -v "error:" "$tmp/out" > "$tmp/dump.json" || true

  local tail
  tail=$(jq -r ".accounts[\"$receiver\"].storage[\"$tail_slot\"] // \"none\"" "$tmp/dump.json")
  if [ "$tail" = 01 ] && [ ! -s "$tmp/error" ]; then
    echo registered
  elif [ "$tail" = none ] && grep -q "error: execution reverted" "$tmp/error"; then
    echo reverted
  else
    cat "$tmp/error" "$tmp/log"
  fi
}

for role in validator builder; do
  if [ "$role" = validator ]; then
    pop_domain=$validator_pop_domain
    other_domain=$builder_pop_domain
  else
    pop_domain=$builder_pop_domain
    other_domain=$validator_pop_domain
  fi
  m0_wide=$(cast keccak "0x${pop_domain#0x}${wide}${bls_pubkey}${xmss_pubkey}")
  m0_narrow=$(cast keccak "0x${pop_domain#0x}${narrow}${bls_pubkey}${xmss_pubkey}")
  m0_other=$(cast keccak "0x${other_domain#0x}${wide}${bls_pubkey}${xmss_pubkey}")

  result=$(run "$role" "$m0_wide")
  [ "$result" = registered ] || fail "$role: expected 32-byte chain id 0x$wide to register: $result"
  result=$(run "$role" "$m0_narrow")
  [ "$result" = reverted ] || fail "$role: expected truncated 8-byte chain id to revert: $result"
  result=$(run "$role" "$m0_other")
  [ "$result" = reverted ] || fail "$role: expected opposite-role PoP domain to revert: $result"
  echo "$role: ok"
done
