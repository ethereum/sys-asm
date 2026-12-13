# Test format: leanXMSS verification, under a full key

Check a signature of a 36-byte message under a public key.
The cases here are under leanVM's test key, which is a full key: the one that the spec gives for its seed, over the 2^32 leaves.

Building a full key hashes every one of its one-time keys, which takes hours.
So the keys of the other suites are over one leaf or over a short range, and their public key isn't the one of the spec.
leanVM built its test key, and its test signature, at the leaf `0xa5c37e19`, is in [`leanvm/`](../../leanvm/xmss/verify/format.md).
This suite adds a second signature under that key, at the leaf next to it.

The format of a case and where the cases come from are in [`valid/format.md`](../valid/format.md).

## Test case format

```yaml
input:
  public_key: Bytes36 -- leanVM's test key
  message: Bytes36 -- the message
  signature: Bytes1894 -- the signature
output: bool -- whether the signature verifies
```

## How the signature is made

The seed of leanVM's test key is public: `S[i] = 37i + 11`, as leanVM's tests build it.
A signature at a leaf needs two things:

- The one-time key of the leaf. Its chains start from SHAKE256 of the seed under the parameter of the key, so the generator computes them.
- The 32 siblings of the path. They come from the tree, which the generator doesn't have.

The leaves `0xa5c37e18` and `0xa5c37e19` have the same parent.
So the first sibling of leanVM's test signature is the leaf of the one-time key at `0xa5c37e18`, and the other 31 siblings are the same for both.
The first sibling of the new signature is the leaf that leanVM's signature computes.

leanVM's function for the starts of the chains isn't public, so the generator has those few lines itself.
A wrong copy of them can't pass, since the generator stops unless three things hold:

- Its lines give leanVM's test signature again at `0xa5c37e19`.
- The leaf of its one-time key at `0xa5c37e18` is the first sibling of leanVM's signature.
- leanVM's `verify` accepts the new signature under leanVM's public key.

The randomizer is the one that leanVM's signer would take, so the signature is the one that leanVM gives for this message at this leaf.

## Cases

There are 9 cases.

`leaf_a5c37e18`, in the family `next_leaf`, is the new signature, and it verifies.
`cases.json` has `full` as the kind of its key.

The 8 cases of `two_signatures` move a part between it and leanVM's test signature, as [`transplant`](../transplant/format.md) does for two pairs of signatures under keys of ours.
`<part>_of_<a>_in_<b>` is the signature of `b` with that part of `a`, where `verify_valid` is leanVM's test signature.
Their output is `false`.

| Part | What the case has | Which check rejects it |
| --- | --- | --- |
| `path` | The 32 siblings of the other signature, which differ in the first one | The root |
| `chain_values` | The 72 chain values of the other signature | The root |
| `randomizer` | The randomizer of the other signature | The codeword check, and the root |
| `index` | The leaf index of the other signature | The codeword check, and the root |

## What the cases don't cover

- A full key at leaf 0 and at the last leaf. Both need a sibling that only the tree of the key has.
- Another full key. This one and its tree are leanVM's.
