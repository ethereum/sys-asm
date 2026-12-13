# Test format: leanXMSS verification, signatures that verify

Check a signature of a 36-byte message under a public key.
Every case here verifies.

The cases have the format of leanVM's `verify` cases and aren't part of leanVM.
The suites next to this one have the inputs that a verifier has to reject, and most of those are a change of a case of this suite.

## Test case format

```yaml
input:
  public_key: Bytes36 -- the public key
  message: Bytes36 -- the message
  signature: Bytes1894 -- the signature, which carries its leaf index
output: bool -- whether the signature verifies, which is true in every case
```

All bytes are hex strings prefixed with `0x`.

A file has the three fields in this order, with each value in single quotes, and a newline after the output.
The loaders in leanxmss-evm-verifier and in sys-asm split a file on its quotes, so they depend on this.

[`cases.json`](../../cases.json) lists every case of every suite: its path, its suite, its family, its leaf, the kind of its key, its output and the checks that it fails.

## Where the cases come from

The generator in `xmss/` of leanxmss-evm-verifier writes them, with leanVM's implementation of leanXMSS at the release in [`RELEASE`](../../leanvm/RELEASE):

```sh
cargo run --release -- vectors
```

With `--check` it fails unless the files are the ones it would write.
CI runs that, so nobody edits a case by hand.

The output of a case is what leanVM's Rust `verify` answers for it.
The `verify` of leanVM's statement in Lean gives the same outputs, with `xmss/leanvm-verify.sh`, and so do the two verifiers in Solidity of `contracts/`, with `forge test`.
CI runs the three on these files.

Every seed, message and value is derived from a public label, so no key here is a secret and a run gives the bytes of the run before.

## Keys

The key that the spec gives for a seed is over the 2^32 leaves, and building it hashes every one of its one-time keys.
So the cases have other kinds of key, and `cases.json` says which in `key`:

| `key` | What it is |
| --- | --- |
| `pruned` | A key that leanVM builds over one leaf, the one of the case. Each such case has a key of its own |
| `range` | A key that leanVM builds over a range of leaves, which the cases of a family share |
| `built` | No secret key. Built from explicit chain starts and siblings, whose chain ends and path fix the root before searching for a codeword |
| `full` | The key of the spec. Only leanVM's test key is one, in [`leanvm/`](../../leanvm/xmss/verify/format.md) and in [`full_key`](../full_key/format.md) |

A verifier sees a root and a parameter of a key and nothing of its tree, so it can't tell them apart.
The cases test verification only.
The public key of a pruned key isn't the one of the spec for its seed, since most siblings of its paths stand for subtrees that were never built.

A one-time key signs one digest, so each case has a message of its own and no two cases are at one leaf of one key.

## Cases

| Family | Leaves | Key |
| --- | --- | --- |
| `bit` | `2^k`, in `bit_<k>` (32 cases) | `pruned` |
| `all_but_bit` | all ones but bit `k`, in `all_but_bit_<k>` (32 cases) | `pruned` |
| `low_ones` | `2^k - 1`, in `low_ones_<k>`, for `k` from 2 to 30 (29 cases) | `pruned` |
| `high_ones` | `2^32 - 2^k`, in `high_ones_<k>`, for `k` from 2 to 30 (29 cases) | `pruned` |
| `named` | the leaf in the name, as `leaf_<8 hex digits>` (16 cases) | `pruned` |
| `drawn` | drawn from a hash (32 cases) | `pruned` |
| `range` | 16 of the first 2^16, under one key | `range` |
| `top_split` | `0x7fffffff` and `0x80000000`, under one key | `range` |
| `unusual_bytes` | 0, `0xffffffff` and `0xa5c37e19` (11 cases) | `built` |
| `zero_in_root` | 0 (2 cases) | `built` |
| `digest_byte` | 0 (1 case) | `built` |
| `from_starts` | 0, `0xffffffff` and `0xa5c37e19` (3 cases) | `built` |
| `refilled` | 0, `0xffffffff` and `0xa5c37e19` (3 cases) | `built` |

### One leaf per case

The leaf index is in the address of every hash of a verification, and each of its bits says on which side a node of the path is.
The first six families choose the leaves for that, and a leaf that two of them would have is in the first one of the table.

- `bit`: one node of the path is a right child, at each of the 32 levels.
- `all_but_bit`: one node is a left child. A verifier with a shorter way for index zero must not take it.
- `low_ones` and `high_ones`: a run of ones from each end. In `low_ones_<k>` the index of the node becomes zero at level `k`.
- `named`: patterns across the bytes of the index, for the byte order and for shifts that cross a byte: `0x55555555`, `0xaaaaaaaa`, `0x5a5a5a5a`, `0xa5a5a5a5`, `0x00ff00ff`, `0xff00ff00`, `0x01020304`, `0x12345678`, `0xdeadbeef`, two bits on each side of a byte in `0x00000180`, `0x00018000` and `0x01800000`, and the first and the last bit in `0x80000001`.
- `drawn`: leaves with no pattern.

`named` also has the three base leaves, which are the ones that the other suites change: 0, `0xffffffff` and `0xa5c37e19`.
Every node of the path is a left child at the first and a right child at the second, and the third has both in each byte of its index.
The third is the leaf of leanVM's test signature, and here it is under a key of ours.

The 16-bit boundary leaves are in these families: `0x00010000` is `bit_16`, `0x0000ffff` is `low_ones_16`, `0x0001ffff` is `low_ones_17`, `0xffff0000` is `high_ones_16` and `0xfffeffff` is `all_but_bit_16`.
Together, the cases of this suite take each of the 72 chains at each of the 4 digits (all 288 arms of an unrolled verifier).

### Keys over a range

The `range` cases are under one key over the leaves from 0 to `0xffff`: the first two leaves, 13 drawn ones and the last, in the order of their leaves.
Their 16 lowest siblings are real nodes of a tree, and the 16 above them stand for subtrees that were never built.
`range_00` and `range_01` are at leaves 0 and 1, which have the same parent.

The two `top_split` cases are under one key over the last leaf under the left child of the root and the first leaf under the right child.
Their paths have no sibling in common.

[`transplant`](../transplant/format.md) moves parts between the two signatures of each pair.

### Built signatures

Because the message digest binds `root`, built signatures use explicit chain starts (`OneTimeKey`): the starts and siblings fix `root` first, then the search finds a codeword under that `root`, and each chain opens to its digit.

`unusual_bytes` has bytes that a signer doesn't give.
They catch a verifier that takes zeros for a missing value, or that reads bytes which it left in memory.
The cases of zeros are at leaf 0, whose index is zeros too, and the cases of `0xff` at `0xffffffff`.

| Case | What it has |
| --- | --- |
| `randomizer_zeros`, `randomizer_ones` | A randomizer of zeros and one of `0xff`. The search for a codeword runs over the second 18-byte half of the message |
| `message_zeros`, `message_ones` | A 36-byte message of zeros and one of `0xff` |
| `chain_values_zeros` | All 72 chain starts at zeros, with chains 0, 71 and every other digit-0 chain carrying 18 zero bytes in the signature |
| `siblings_zeros` | The 32 siblings at zeros |
| `last_sibling_zeros` | The last sibling at zeros, so the signature ends with 18 zero bytes. [`length`](../length/format.md) cuts those bytes off |
| `siblings_equal_to_nodes` | Each sibling is the node that it is hashed with, at `0xa5c37e19` |
| `parameter_zeros`, `parameter_ones` | A public parameter of zeros and one of `0xff` |
| `all_ones` | Parameter, leaf index, randomizer, all 32 siblings and all chain starts at `0xff`, with chains 0, 71 and every other digit-0 chain carrying 18 bytes of `0xff` |

No case has every byte at `0xff`: the digest is then fixed, and it isn't a codeword.
That input is in [`degenerate`](../degenerate/format.md).

`zero_in_root` has a root whose first byte is zero and one whose last byte is zero, for a verifier that drops zeros at one end of the root.
The root is a hash, so the generator draws the last sibling again until the root has the byte, about 256 times.

`digest_byte` has a digest with a byte of `0x40`, in `digest_byte_40`: in MSB-first `base_2b`, the first of the four digits of that byte is 1 and the other three are 0.

`from_starts` has signatures built as a signer builds them, from the starts of the chains.
The chain values below the ones of the signature are then known, and `transplant` needs them.

`refilled` has signatures built with drawn siblings under the root that they reach, at the three base leaves, paired with [`root`](../root/format.md)'s `refilled` cases under an older root.

## What the cases don't cover

- A full key at leaf 0 and at the last leaf. `full_key` has two leaves next to each other in the middle of the tree.
- A digest with all its digits at one value.
- Signing, key generation and the public key of a seed. These cases only say what a verifier answers.
