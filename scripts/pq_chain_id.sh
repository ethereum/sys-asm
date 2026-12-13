#!/bin/bash
# Checks that the EIP-8483 contracts hash the chain id as a 32-byte word, on a
# chain whose id doesn't fit in 8 bytes.
#
#     ./scripts/pq_chain_id.sh
#
# A proof of possession signs the chain id. The tests of
# test/PQRegistration.t.sol can't run on a chain with an id of 2^64 or more,
# since forge doesn't take one, and geth's `evm` does. leanxmss_pop.json has
# two proofs for other chains: one for the chain 0x8102030405060708, and one
# for the chain whose id has those 8 bytes after 24 more. This script runs each
# contract on the second chain. The contract must accept the proof for that
# chain, and reject the proof for the first one, which a contract that reads
# the chain id on 8 bytes would accept.
#
# It needs jq and bc. It runs the `evm` of the EVM variable, or else installs
# geth's in bin/, which needs Go.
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

pop=test/vectors/leanxmss/leanxmss_pop.json
sender=0x00000000000000000000000000000000000000f1
# The address that `evm run` puts the code at.
receiver=0x0000000000000000000000007265636569766572
tail_slot=0x0000000000000000000000000000000000000000000000000000000000000003

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fail() {
  echo "FAIL: $*"
  exit 1
}

# The two chain ids, as numbers in hex. The first has 8 bytes. The second has
# more, and its last 8 are the first.
narrow=$(jq -r '.otherChain[0].chainId' "$pop")
wide=$(jq -r '.otherChain[1].chainId' "$pop")
[ ${#narrow} -eq 18 ] && [ ${#wide} -gt 18 ] && [ "${wide: -16}" = "${narrow#0x}" ] ||
  fail "unexpected chain ids in $pop"

# The genesis file gives the chain its id, as a number, and the sender the fee.
chain=$(echo "ibase=16; $(echo "${wide#0x}" | tr a-f A-F)" | BC_LINE_LENGTH=0 bc)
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
  "alloc": { "$sender": { "balance": "0xde0b6b3a7640000" } },
  "difficulty": "0x0",
  "gasLimit": "0x1c9c380"
}
EOF

# run sends the request of an entry of otherChain to a contract, with the fixed
# registration fee (0.0005 ETH). The storage is empty, so the inhibitor slot is
# zero and requests are accepted. It prints "registered" if the request is in
# the queue, "reverted" if the call reverted and wrote nothing, and the output
# of evm otherwise.
run() {
  local role=$1 entry=$2 data='.blsPubkey + .xmssPubkey[2:] + .signature[2:]'
  if [ "$role" = validator ]; then
    data='.blsPubkey + .xmssPubkey[2:] + .pqData[2:] + .signature[2:]'
  fi
  jq -r ".otherChain[$entry] | $data" "$pop" > "$tmp/request.hex"

  # evm prints the state after the call, and an error after it if the call
  # failed.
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
  result=$(run "$role" 1)
  [ "$result" = registered ] || fail "$role: the proof for the chain $wide: $result"
  result=$(run "$role" 0)
  [ "$result" = reverted ] || fail "$role: the proof for the chain $narrow: $result"
  echo "$role: ok"
done
