# leanXMSS test vectors

Test vectors of leanXMSS verification, and of the proofs of possession that the registration contracts of [EIP-8483](https://eips.ethereum.org/EIPS/eip-8483) check.

They follow leanVM's leanXMSS at the release in [`leanvm/RELEASE`](leanvm/RELEASE): one XMSS tree of height 32, a public key of 36 bytes, a message of 36 and a signature of 1894.

[leanxmss-evm-verifier](https://github.com/ethereum/leanxmss-evm-verifier) writes them, and [ethereum/sys-asm](https://github.com/ethereum/sys-asm) copies them for the tests of its verifier and of its contracts.
This directory needs nothing else of the repository, so it can be copied alone.
[`SHA256SUMS`](SHA256SUMS) has the SHA-256 of every other file here, and `sha256sum -c SHA256SUMS` checks a copy from inside it.
The sums say that a copy is whole.
A whole copy can still be an old one, so a copy should also record the commit that it was made from.

## Layout

| Path | Contents |
| --- | --- |
| `leanvm/RELEASE`, `leanvm/COMMIT` | The release of leanVM that the vectors follow, and the commit of its tag |
| `leanvm/xmss/known_answer.hex`, `leanvm/xmss/known_answer_rejects.hex` | The two files that leanVM tests its leanXMSS on, byte for byte |
| `leanvm/xmss/verify/<case>/data.yaml` | leanVM's 12 cases, converted from those two files. [`format.md`](leanvm/xmss/verify/format.md) says what they are |
| `verify/<suite>/<case>/data.yaml` | The cases of leanxmss-evm-verifier, in a directory per suite with its `format.md` |
| `trace/<case>.json` | What a verification computes for three cases, step by step |
| `leanxmss_pop.json` | Proofs of possession, and requests that a registration contract has to reject |
| `cases.json` | The list of every case |
| `SHA256SUMS` | The sums |

## Cases

A case is a directory with a `data.yaml`:

```yaml
input:
  public_key: '0x…'
  message: '0x…'
  signature: '0x…'
output: true
```

All bytes are hex strings prefixed with `0x`.
A file has the three fields in this order, with each value in single quotes, and a newline after the output.
The loaders in leanxmss-evm-verifier and in sys-asm split a file on its quotes, so they depend on this.

The output is what the spec answers, and every verifier has to give it:

| Output | Meaning | A verifier of the EVM |
| --- | --- | --- |
| `true` | The signature verifies | Returns true |
| `false` | It doesn't | Returns false, or reverts |
| `null` | A field has another size than 36, 36 and 1894 bytes, so the spec has no answer | Returns false, or reverts |

There are 733 cases: 210 verify, and 523 are rejected.

| Suite | Cases | What it has |
| --- | --- | --- |
| [`leanvm`](leanvm/xmss/verify/format.md) | 12 | leanVM's test signature, under a full key, and leanVM's 11 changes of it |
| [`valid`](verify/valid/format.md) | 208 | Signatures that verify, at leaves chosen for the path, with every chain at every digit, and with unusual bytes |
| [`leaf_index`](verify/leaf_index/format.md) | 97 | A signature that verifies, with another leaf index |
| [`codeword`](verify/codeword/format.md) | 22 | Digests that aren't codewords, in signatures that pass every other check |
| [`tampered`](verify/tampered/format.md) | 147 | A signature that verifies, with a change to one part of the input |
| [`transplant`](verify/transplant/format.md) | 58 | A signature that verifies, with a part moved: along its chain, swapped with another, or taken from another signature of the key |
| [`root`](verify/root/format.md) | 158 | A key whose root the signature doesn't reach: zeros, a changed bit, a value on the way |
| [`length`](verify/length/format.md) | 20 | A field of another size |
| [`degenerate`](verify/degenerate/format.md) | 2 | Every byte at zero, and at `0xff` |
| [`full_key`](verify/full_key/format.md) | 9 | A second signature under leanVM's test key, and parts moved between the two |

Each `format.md` says what the families of its suite are, how they are built, which check rejects them and what they don't cover.

## `cases.json`

The list has an entry for every case, in the order of the table above:

```json
{
  "path": "verify/tampered/sibling_16_last_byte_leaf_00000000",
  "suite": "tampered",
  "family": "sibling_bit",
  "leaf": 0,
  "key": "pruned",
  "output": false,
  "fails": ["root"],
  "base": "verify/valid/leaf_00000000"
}
```

| Field | Contents |
| --- | --- |
| `path` | The directory of the case, from this one. leanVM's cases are deeper than the others, so a path can't be built from a suite and a name |
| `suite`, `family` | The suite, and the family of the case in it |
| `leaf` | The leaf index, which is the first 4 bytes of the signature, little-endian. `null` for a signature with fewer bytes |
| `key` | The kind of key: `pruned`, `range`, `built` or `full` |
| `output` | The output of the case |
| `fails` | The checks that the input fails, of `size`, `codeword` and `root`. Empty for a case that verifies |
| `base` | For a case that is a change of another one, the path of that one |

`fails` is what a verification that runs every check finds.
A wrong size is alone there, since nothing can run after it.
With a digest that isn't a codeword the chains are still walked, by the digits that the digest has, and `root` says whether they reach the root of the key.
So a case with `codeword` alone passes every other check, and one with `root` alone has a digest that is a codeword.

A test that replays the cases should read this list, and fail on a case that the list has and the directory doesn't, or the other way around.
It should also name the suites and the families that it expects.
The tests in Solidity of leanxmss-evm-verifier check the suites, counts, outputs and leaves against `cases.json` in `contracts/test/Vectors.t.sol`.

## Keys

The key that the spec gives for a seed is over the 2^32 leaves, and building it hashes every one of its one-time keys, which takes hours.
So most cases are under another kind of key:

| `key` | What it is |
| --- | --- |
| `pruned` | A key that leanVM builds over one leaf, the one of the case |
| `range` | A key that leanVM builds over a range of leaves, which several cases share |
| `built` | No secret key. The chain values and the siblings are any bytes, and the public key has the root that the signature reaches, or a root chosen for the case |
| `full` | The key of the spec. leanVM's test key is the only one |

A verifier sees a root and a public parameter, and can't tell these apart.
The cases test verification only: the public key of a pruned key isn't the one that the spec gives for its seed.

Every seed and every BLS key here is test data, made from the hash of a public label.
None is a secret, and none should be used for anything else.

## Traces

`trace/` has the values that a verification computes for three cases that verify: `leaf_00000000` and `leaf_ffffffff` of `valid`, and leanVM's `verify_valid`.
When two verifiers differ on a case, a trace says at which hash.

| Field | Contents |
| --- | --- |
| `case` | The path of the case |
| `leafIndex`, `parameter`, `root` | The leaf index of the signature, and the two halves of the public key |
| `digest`, `digits`, `digitSum` | The digest, its 72 digits and their sum |
| `chainEnds` | The end of each of the 72 chains |
| `leaf` | The leaf, which hashes the 72 ends |
| `nodes` | The node of the path at each level from 1 to 32. The last one is the root |
| `hashes` | The bytes that some of the hashes take, each with the value that the hash gives |

Each entry of `hashes` has the whole input of one hash, `input`, and its first 18 bytes of Keccak-256, `output`.
`hash` says which one it is:

| `hash` | Input | Bytes |
| --- | --- | --- |
| `digest` | randomizer, parameter, root, domain frame, message, leaf index | 122 |
| `chainStep` | parameter, address, chain value. `chain` and `from` say which step: the one of that chain that leaves that position | 58 |
| `leaf` | parameter, address, the 72 chain ends | 1336 |
| `node` | parameter, address, left child, right child. `level` and `index` say which node. There is one for the levels 1, 17 and 32 | 76 |

The chain step is one of a chain other than chain 0, from a position other than 0, so the two fields of its input that are often zero aren't.

## Proofs of possession

A proof of possession is a leanXMSS signature at any leaf, by the XMSS key, of

```
M = keccak256(DOMAIN ‖ chain_id (32) ‖ bls_pubkey (48) ‖ xmss_pubkey (36)) ‖ 0x00000000
DOMAIN = keccak256("leanXMSS registration proof of possession v1")
```

A registration contract computes `M` from the two keys of a request and its own chain ID, right-padded with four zero bytes to 36 bytes, and accepts the request when the signature verifies.
[`leanxmss_pop.json`](leanxmss_pop.json) has requests that a contract has to accept and requests that it has to reject, for chain ID 31337, which is the one of a forge test.
They are signed here because sys-asm has no signer.

| Field | Contents | `verifies` | `registers` |
| --- | --- | --- | --- |
| `chainId` | The chain ID of the file, as a string with the number in hex | | |
| `popDomain` | `DOMAIN` | | |
| `proofs` | Proofs that register, at distinct leaves (`0`, `0xa5c37e19` and `0xffffffff` by default) | true | true |
| `zeroLastSibling` | A proof whose last 18 bytes are zeros. A contract with no size check also accepts it without those bytes | true | true |
| `wrongMessage` | Signatures of what a wrong computation of `M` gives, each with a `name` | true | false |
| `notCodeword` | Requests whose digest isn't a codeword and that reach the root of their key: `sum146` and `sum148` | false | false |
| `wrongRoot` | Requests whose digest is a codeword and that miss the root of their key: `firstHalf`, `lastHalf` and `zeroKey` | false | false |
| `otherChain` | A proof for each of two other chains, with its `chainId` | true | false |
| `leftOut` | The entries that this file doesn't have | | |

Every object with a signature has the same fields:

| Field | Contents |
| --- | --- |
| `name` | In `wrongMessage`, `notCodeword` and `wrongRoot`, what the entry is |
| `chainId` | In `otherChain`, the chain that the proof is for |
| `blsPubkey`, `xmssPubkey` | The two keys of the request |
| `pqData` | The 36 bytes that a validator's request has between the keys and the proof. The proof doesn't sign them |
| `message` | The message that the signature was made for. It is `M` for the two keys on the chain of the file, but in `wrongMessage` and in `otherChain` |
| `leafIndex` | The leaf index, which the signature starts with |
| `signature` | The signature |
| `verifies` | Whether the signature verifies for `message` under `xmssPubkey` |
| `registers` | Whether a contract on the chain of the file has to accept the request |

A signature can verify in a request that a contract rejects, because its message isn't `M`.
So `verifies` and `registers` differ in `wrongMessage` and `otherChain`.

Every entry has keys of its own.
A proof doesn't depend on the role, so it registers in the validator contract and in the builder contract.

### The entries that have to fail one check

`verifies` alone doesn't say that an entry is what its field says: junk has `verifies` false too, and a contract rejects it with or without the check that the entry is for.
So each of these passes every check but one, and a reader can compute that again from the bytes:

- `notCodeword`: the message is `M`, the digits of the digest sum to 146 and to 148, and the chains reach the root of the key. Only the codeword check rejects.
- `wrongRoot`: the message is `M` and the digest is a codeword. The root that the chains reach differs from the key's in its first 9 bytes only in `firstHalf`, and in its last 9 bytes only in `lastHalf`. A contract that compares half of the root accepts one of them. In `zeroKey` the key is 36 zero bytes.
- `otherChain`: the message is `M` on the chain of the entry. The first chain ID is `0x8102030405060708`, which has the high bit of its 8 bytes set. The second is the first with 24 more bytes above it, for a contract that reads the chain ID on 8 bytes.

### Wrong messages

Each entry of `wrongMessage` signs what a contract with a mistake in its computation of `M` would hash (or how it pads the 32-byte hash to 36 bytes).
The parts are the ones of `M`, in its order, unless the row says otherwise:

| `name` | What is signed |
| --- | --- |
| `noDomain` | The chain ID and the two keys |
| `noChainId` | The domain and the two keys |
| `noBlsPubkey` | The domain, the chain ID and the XMSS key |
| `noXmssPubkey` | The domain, the chain ID and the BLS key |
| `noParameter` | `M` without the last 18 bytes of the XMSS key, which are its public parameter |
| `zeroDomain` | 32 zero bytes where the domain goes |
| `zeroChainId` | 32 zero bytes where the chain ID goes |
| `swappedKeys` | The XMSS key before the BLS key |
| `chainIdEightBytes` | The chain ID in 8 bytes |
| `chainIdLittleEndian` | The 32 bytes of the chain ID in the other order |
| `paddedBlsPubkey` | 16 zero bytes after the BLS key |
| `leftPaddedBlsPubkey` | 16 zero bytes before the BLS key |
| `domainNotHashed` | The name of the domain where its hash goes |
| `withPqData` | `M` with the `pqData` of the entry after the XMSS key |
| `nextChainId` | The chain ID plus one |
| `xmss32Bytes` | `M` with only the first 32 bytes of the XMSS key |
| `leftPaddedMessage` | Four zero bytes before the 32-byte hash instead of after it |
| `dirtyMessageTail` | Four non-zero bytes (`0xdeadbeef`) in place of the four trailing zero bytes |

`zeroDomain` and `zeroChainId` are what a contract hashes when it doesn't write that part to memory, which isn't the message with the part left out.
`withPqData` is for a validator's request, which is the one that has those bytes, and it has to be sent with the `pqData` of the entry.

### Another chain

`cargo run --release -- pop --chain-id <id> --out <file>` in `xmss/` writes the file of another chain.
An entry that would register on that chain is left out, and `leftOut` names it, such as `wrongMessage.zeroChainId` on chain 0.

## How the vectors are written and checked

`xmss/sync-vectors.sh` copies leanVM's two files and converts them to the 12 cases.
The generator in `xmss/` writes the rest, with leanVM's implementation of leanXMSS:

```sh
cargo run --release -- vectors
xmss/sums.sh
```

No case is edited by hand: `cargo run --release -- vectors --check` fails unless the files are the ones that it would write, and CI runs it.

The outputs have three checks that share no code with each other, and CI runs them on every case:

- leanVM's Rust `verify`, with `cargo run --release -- check ../vectors/cases.json ../vectors/leanxmss_pop.json`. It also computes each entry of `leanxmss_pop.json` again from its bytes.
- The `verify` of leanVM's statement in Lean, with `xmss/leanvm-verify.sh`.
- The two verifiers in Solidity of `contracts/`, with `forge test`. The one with loops also finds the checks that `fails` has for each case, and the values of each trace.

The cases also have to be enough, so that a wrong verifier fails one of them.
`contracts/test/helpers/LeanXmssReference.mutants.toml` has mutants of the verifier with loops for that: the verifier with one mistake each, like `>=` in the codeword check or a path of 31 levels.
Each row names the cases that have to show its mistake, and `contracts/scripts/reference-mutants.py` fails unless they do.
A mutant that accepts more than the verifier has to accept one of the rejected cases that its row names.

## What the vectors don't cover

- Three bits of the digit sum. A codeword check that ignores bit 7 of the sum accepts a sum of 19, one that ignores bit 6 accepts 211, and one that ignores bit 5 accepts 179. No search finds any of those digests.
- A digest with all its digits at one value.
- Every digit that the sum can leave out. A codeword check that leaves out one digit accepts a sum of 148 when that digit is 1, and the cases with that sum show it for most of the 72 digits, and not for all of them.
- A signature with 65,536 more bytes, which a size check on the two low bytes of the size accepts. The case would be 135 kB.
- A full key at leaf 0 and at the last leaf. `full_key` has two leaves next to each other in the middle of the tree.
- Signing and key generation. The vectors say what a verifier answers.

A test of the codeword check by itself, on any 18 bytes, covers the first three, and a test that tries that size covers the fourth.

`otherChain` has a proof for a chain ID above 2^64.
A test has to run on that chain to use it, and a forge test can't: forge takes a chain ID of 64 bits.
