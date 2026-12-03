#!/bin/bash
# Copies the test vectors of the EIP-8483 proof of possession from a checkout of
# leanxmss-evm-verifier.
#
#     ./scripts/pq_vectors.sh <path to leanxmss-evm-verifier>
#
# It writes to test/vectors/pq_proof_of_possession/ the proofs of possession
# the contract tests use (leanxmss_pop.json), the `verify` cases for a verifier
# at the reserved leaves and the commit of the checkout (COMMIT). The cases are
# in the format of EthLib's, in directories with the names they have there:
#
#     leaf0, leaf_last, leaf_mixed   the same 66 cases at leaf 0, at the last
#                                    reserved leaf and at one with mixed bits
#     reserved                       signatures by leanVM at the reserved
#                                    leaves and past them
#     index_check                    cases that only the check of the leaf
#                                    index rejects
#
# It also replaces test/vectors/ethlib/ with EthLib's `verify` cases and the
# EthLib commit they come from, as that repository has them.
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
# doesn't stay here. The format.md of each directory describes its cases. It
# stays in that repository.
for cases in leaf0 leaf_last leaf_mixed reserved index_check; do
  rm -rf "$pop/$cases"
  mkdir -p "$pop/$cases"
  cp -R "$src/$cases/verify" "$pop/$cases/verify"
  rm -f "$pop/$cases/verify/format.md"
done
rm -rf "$ethlib"
mkdir -p "$ethlib/xmss"
cp -R "$src/ethlib/xmss/verify" "$ethlib/xmss/verify"
cp "$src/ethlib/COMMIT" "$ethlib/COMMIT"
rm -f "$ethlib/xmss/verify/format.md"

# Only the vectors are copied, so the commit is theirs unless one of them has
# a change that isn't committed.
commit=$(git -C "$1" rev-parse HEAD)
if [ -n "$(git -C "$1" status --porcelain -- "$vectors")" ]; then
  commit="$commit-dirty"
fi
echo "$commit" > "$pop/COMMIT"
echo "copied the proof of possession vectors at $commit"
