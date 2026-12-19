# Test vectors

Language-neutral vectors for v0.2.0. `python/test_vectors.py` runs them. An
implementation in another language conforms if it gets the same results.

## `keys.json`

Fixed Ed25519 keys: the seeds of RFC 8032 section 7.1, TEST 1 and TEST 2,
with their public keys and `did:key` identifiers. Do not use them outside
tests.

## `cases/*.json`

One case per file. `input` is the raw JSON text of an unsigned record, kept
as a string because some inputs (duplicate keys, `1.0`) do not survive normal
JSON loading.

- `expect: "accept"` — parse `input` strictly, then sign it with `key`.
  - `canonical_hex` is the RFC 8785 canonical form of the record without
    `signature`, as hex. These are the bytes that are signed.
  - `signature` is the expected `signature` field. Ed25519 is deterministic,
    so it must match exactly.
  - The signed record must validate against the schema.
- `expect: "reject"` — the record must be rejected.
  - `reject_at: "parse"`: the strict parser must refuse `input`.
  - `reject_at: "schema"`: the parser accepts `input`. Sign it with `key`,
    then validate the signed record: validation must fail, and only because
    of the rule that `reason` names. (The unsigned input fails anyway,
    because `signature` is required.)
  - `reason` names the rule: `float`, `duplicate_key`, `non_nfc`,
    `non_ascii_key`, or `non_ascii_identifier`.

Case `07-nfc-text` has a non-ASCII value in NFC. Case `08-nfd-text` is the same
text in NFD and must be refused at parse, never normalized. Case
`09-non-ascii-identifier` has NFC text in `subject.id`, which must be printable ASCII.

Accepted cases `01-baseline`, `04-negative-zero`, and `07-nfc-text` were
checked once against an independent implementation: Node.js `crypto` with a
sorted-key `JSON.stringify` canonicalizer. This check is valid only because
all keys are ASCII, where UTF-16 order equals byte order.
