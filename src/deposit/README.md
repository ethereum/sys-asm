# Draft Izar deposit variants

The registry-backed and stateless contracts share a wire format and use
the same verifier. Each accepts deposits and top-ups with a minimum of 1 ETH
and requires the exact wei value declared in calldata.

| Byte | SSZ record fields in order | Record size |
| --- | --- | ---: |
| `0x07` | XMSS key, VRF root, execution address, maximum effective balance, amount | 116 |
| `0x08` | XMSS key, execution address, amount | 68 |
| `0x09` | Validator XMSS key, amount | 48 |
| `0x0a` | Builder XMSS key, amount | 48 |

Calldata is the method byte and SSZ record. Deposit methods append a
2,264-byte proof. Top-up methods carry no proof.
The XMSS key is the 20-byte parameter followed by the 20-byte root.
The VRF root is 40 bytes and the address is 20 bytes. The balance limit
and amount are little-endian uint64 values in Gwei.

Every accepted call emits a zero-topic log containing the method byte
and the exact SSZ record. EL groups separate lists for validator and
builder requests in [consensus-specs PR 6117][izar]. Receipt extraction
and deployment are outside this draft.

## Admission controls

Both variants start inhibited. Only a zero-value call from
`SYSTEM_ADDRESS` can set the Boolean inhibitor. Its calldata is
`0x8000` to activate or `0x8001` to inhibit. Toggling admission
preserves the current block's counts.

Each role admits up to 64 deposits and top-ups combined per block. Before user transactions,
EL calls the deposit contract from `SYSTEM_ADDRESS` with empty calldata
and zero value to reset both counts. The hook leaves the inhibitor
intact. Failed deposits consume no capacity.

The public read-only calls `0x81` and `0x82` return remaining validator and
builder capacity as a 32-byte big-endian word. They return zero while
inhibited.

The registry variant requires a writer grant and rejects occupied
keys. Validator and builder occupancy domains are separate, so the
same key may deposit once per role. The stateless variant allows valid
repeat deposits, with CL deciding whether to create or credit a record.

Top-ups can only credit an existing CL record. The registry variant
requires a matching role entry. The stateless variant cannot check
existence. Value sent in a top-up that the CL ignores has no refund path.

Both runtimes call the pinned Hegota verifier. The 40-byte proof message
is the Keccak-256 hash of the role domain, 32-byte big-endian chain ID,
and SSZ record without its amount, followed by eight zero bytes. The
domains hash the UTF-8 labels `PQ validator deposit v2` and
`PQ builder deposit v2`. The registry-backed runtime depends on the
[System Registry draft][registry]. The registry address `0x8395` is
provisional and the verifier address is the existing Hegota fixture
address `0x0435cdb9d078c10dd7bf49838f916c1a260c8483`.

[izar]: https://github.com/ethereum/consensus-specs/pull/6117
[registry]: https://github.com/ethereum/sys-asm/pull/65

## Source

The GEAS sources are adapted from system-contracts revision
`982827c4137e47c787bd9997368999ccb9d67e3a` under the accompanying MIT license.

The System Registry dependency was checked at draft PR 65 head `4f7bc49`.
