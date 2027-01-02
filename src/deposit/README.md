# Draft Izar deposit contract

The registry-backed contract accepts deposits and top-ups with a minimum
of 1 ETH and requires the exact wei value declared in calldata.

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

Deposits and top-ups emit a zero-topic log containing the request byte
and the exact SSZ record. EL groups separate lists for validator and
builder requests, expanding top-ups into the corresponding deposit record. Receipt extraction
and deployment are outside this draft.

## Validator preregistration

The build includes `preregistrations.eas` and calls its
selector hook from shared dispatch.
The draft uses local call bytes `0x0b` and `0x0c`.

- `0x0b` takes the 108-byte validator configuration followed by the same
  2,264-byte proof of possession. It requires zero value and open
  admission. The first call stores a `PREREGISTERED` commitment and emits
  a zero-topic log with byte `0x0b` and the configuration. A call with the same pending
  commitment still verifies the proof and succeeds without a write or
  log.
- `0x0c` takes the ordinary 116-byte validator deposit record without a
  proof. Any caller can fund a matching reservation with the exact wei
  value. Finalization uses one validator capacity slot, replaces the
  reservation type with `ADMITTED` and emits the ordinary `0x07`
  validator deposit log with the unchanged SSZ record.

The preregistration log has no entry in the EL request table. Finalization
uses the existing EL receipt route for validator deposits. A pending
reservation accepts finalization or preregistration with the same configuration.

## Admission controls

The contract starts inhibited. Only a zero-value call from
`SYSTEM_ADDRESS` can set the Boolean inhibitor. Its calldata is
`0x8000` to activate or `0x8001` to inhibit. Toggling admission
preserves the current block's counts.

Each role admits up to 64 funding calls per block. The first successful
funding call in a block resets both counters and increments the funded
role's counter. Successful funding calls forward their full payment to
the zero address.

The public read-only calls `0x81` and `0x82` return remaining validator and
builder capacity as a 32-byte big-endian word. They return zero while
inhibited.

The contract requires a writer grant and rejects direct deposits for
occupied keys. Validator and builder occupancy domains are separate, so
the same key may deposit once per role. Registry values contain a type
byte (`0x01` for admitted, `0x02` for preregistered) followed by the first
31 bytes of `keccak256(key_domain || configuration)`. The configuration
excludes the amount. Top-ups require an admitted key in the matching role.

The contract calls the pinned Hegota verifier. The 40-byte proof message
is the Keccak-256 hash of the role domain, 32-byte big-endian chain ID,
and SSZ payload, followed by eight zero bytes. The domains hash the
UTF-8 labels `PQ validator deposit v1`, `PQ builder deposit v1` and
`PQ validator preregistration v1`. Direct deposit proofs cover the full
record including the amount. Preregistration proofs cover the validator
configuration. The registry-backed runtime depends on the
[System Registry draft](../../README.md#draft-system-registry). The registry address `0x8395` is
provisional and the verifier address is the existing Hegota fixture
address `0x0435cdb9d078c10dd7bf49838f916c1a260c8483`.

## Source

The GEAS sources are adapted from system-contracts revision
`982827c4137e47c787bd9997368999ccb9d67e3a` under the accompanying MIT license.

The System Registry dependency was checked at draft PR 65 head `4f7bc49`.
