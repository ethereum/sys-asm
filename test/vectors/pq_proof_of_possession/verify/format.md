# Test format: leanXMSS verification at leaf 0

Check a signature at leaf index 0 of a 32-byte message under a public key.

These cases are for a verifier that only verifies at leaf 0, like the one that the registration contracts of [ethereum/sys-asm](https://github.com/ethereum/sys-asm) include.
Only two of EthLib's 40 `verify` cases are at leaf 0, a valid signature and one of zero bytes.
Such a verifier rejects the other 38 at the leaf index or at the length of the input, so they don't test the rest of its checks.
The cases here have the format of EthLib's and aren't part of EthLib.

## Test case format

```yaml
input:
  public_key: Bytes32 -- the public key
  message: Bytes32 -- the message
  signature: Bytes2404 -- the signature, whose leaf index is 0
output: bool -- whether the signature verifies
```

All bytes are hex strings prefixed with `0x`.

A file has the three fields in this order, with each value in single quotes, and a newline after the output.
The loaders in leanxmss-evm-verifier and in sys-asm split a file on its quotes, so they depend on this.

## Where the cases come from

`LeanXmssReferenceTest`, in `contracts/test/LeanXmssReference.t.sol` of leanxmss-evm-verifier, builds them.
One of its tests fails when a file isn't the one it builds, and writes the files again when asked to.

The cases are built without a secret key.
The chain values and the siblings are random, and the public key has the root that the signature reaches.
Only the randomizers are searched for, so that the digest of each layer is the one its case needs.

The outputs are what both verifiers of that repository answer, the one with loops and the unrolled one.
leanVM's `verify` gives the same outputs, with `cargo run --release -- --check` in `xmss/`.

## Condition

A signature verifies when both layers' digests are codewords, and the top layer's path reaches the root of the public key.

A digest has 64 digits of 2 bits each.
It is a codeword when its last 6 digits are zero and its first 58 sum to 106.

In every case the first four bytes of the signature, which are its leaf index, are zero.
The first byte of each of its two randomizers isn't zero.
In the bottom randomizer that is the byte after the leaf index, so a verifier that reads more than four bytes as the index rejects the valid cases.

## Cases

There are 66 cases, and 9 of them verify.
Every name starts with `verify_leaf0_`, followed by the prefix of its kind:

| Prefix | Cases | Output |
| --- | --- | --- |
| `valid_` | 4 | true |
| `last_chains_` | 4 | true |
| `other_top_` | 2 | true for `other_top_new_root`, false for `other_top_old_root` |
| `past_all_106_` | 26 | false |
| `past_first_106_` | 24 | false |
| `sum_` | 6 | false |

### Valid signatures

The cases `valid_0` to `valid_3` verify.

Chain `i` has its digit in byte `i / 4` of the digest, at position `i % 4` of that byte.
A verifier whose chains run in a loop over the bytes of the digest has code for each of the four positions, and that code branches on the digit.
In each layer, the four signatures have each of the four digits at each of the four positions, so they run all of that code.

They don't have each of the 58 chains at each digit, which a verifier with its own code for each chain needs.

### The last two chains

The cases `last_chains_0` to `last_chains_3` verify too.
In `last_chains_<i>`, chain 56 has the digit `i` and chain 57 the digit `3 - i`, in both layers.
So each of the last two chains has each of the four digits, in each layer.

The 58 chains take 14 bytes of the digest and half of the next one.
A verifier whose loop runs the four chains of a byte in a pass leaves the loop in the middle of its last pass, after chains 56 and 57.
With these cases it leaves after each digit.

### Another top layer

The two cases named `other_top` have the signature of `valid_0` with other chain values and siblings in its top layer.
The digest of the top layer doesn't depend on them, so it is the same codeword, and the signature reaches another root.

The public key of `other_top_new_root` has that root, and the case verifies.
The public key of `other_top_old_root` is the one of `valid_0`, and the case doesn't.

### Digests that aren't codewords

In the other 56 cases the digest of one layer isn't a codeword and the other layer's is.
The public key has the root that the chain values and the siblings reach at the first 58 digits of each digest.
So the codeword check of that layer is the only check that rejects the signature.

The name gives the layer, `bottom` or `top`, after the prefix, and then the digits of its digest:

| Name | Digits 58 to 63 | Sum of digits 0 to 57 | Sum of the 64 digits |
| --- | --- | --- | --- |
| `past_all_106_<layer>_digit_<n>_is_<v>` | digit `n` is `v`, the others are zero | 106 - `v` | 106 |
| `past_all_106_<layer>_any` | not all zero | less than 106 | 106 |
| `past_first_106_<layer>_digit_<n>_is_<v>` | digit `n` is `v`, the others are zero | 106 | 106 + `v` |
| `sum_<layer>_105` | all zero | 105 | 105 |
| `sum_<layer>_107` | all zero | 107 | 107 |
| `sum_<layer>_not_106` | all zero | not 106 | not 106 |

`n` goes from 58 to 63 and `v` is 1 or 2, so each of these cases has one of the twelve bits past the 58th digit set.

There are two kinds with one bit set because the check can be written in two ways.
A check that sums the first 58 digits rejects a `past_all_106` case on the sum, even with a wrong test of the last 6 digits.
So `past_all_106` catches a wrong test in a check that sums the 64 digits, and `past_first_106` in a check that sums the first 58.

## What the cases don't cover

They don't have other leaf indices or inputs of other lengths, which EthLib's cases have.

They don't have a valid signature with one changed bit either, like EthLib's cases named `tampered`.
A test can make those from a valid case.
