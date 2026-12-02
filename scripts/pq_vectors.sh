#!/bin/bash
# Copies the test vectors of the EIP-8483 proof of possession from a checkout of
# leanxmss-evm-verifier.
#
#     ./scripts/pq_vectors.sh <path to leanxmss-evm-verifier>
#
# It writes to test/vectors/pq_proof_of_possession/ the proofs of possession
# the contract tests use (leanxmss_pop.json), the `verify` cases at leaf 0
# (verify/) and the commit of the checkout (COMMIT). It also replaces
# test/vectors/ethlib/ with EthLib's `verify` cases and the EthLib commit they
# come from, as that repository has them.
set -euo pipefail

if [ $# -ne 1 ]; then
  echo "Usage: $0 <path to leanxmss-evm-verifier>"
  exit 1
fi

vectors=contracts/test/vectors
src=$(cd "$1" && pwd)/$vectors
root=$(cd "$(dirname "$0")/.." && pwd)
pop="$root/test/vectors/pq_proof_of_possession"
ethlib="$root/test/vectors/ethlib"

mkdir -p "$pop"
cp "$src/leanxmss_pop.json" "$pop/leanxmss_pop.json"

# The directories of cases are replaced, so a case that was removed there
# doesn't stay here.
rm -rf "$pop/verify" "$ethlib"
cp -R "$src/leaf0/verify" "$pop/verify"
mkdir -p "$ethlib/xmss"
cp -R "$src/ethlib/xmss/verify" "$ethlib/xmss/verify"
cp "$src/ethlib/COMMIT" "$ethlib/COMMIT"

# The format.md of each directory describes its cases. It stays in that
# repository.
rm -f "$pop/verify/format.md" "$ethlib/xmss/verify/format.md"

# Only the vectors are copied, so the commit is theirs unless one of them has
# a change that isn't committed.
commit=$(git -C "$1" rev-parse HEAD)
if [ -n "$(git -C "$1" status --porcelain -- "$vectors")" ]; then
  commit="$commit-dirty"
fi
echo "$commit" > "$pop/COMMIT"
echo "copied the proof of possession vectors at $commit"
