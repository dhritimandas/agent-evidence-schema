# Evidence Record — field specification

Schema version `0.2.0`. Enforced in `schema/evidence-record-v0.2.json`.

A note on strictness: fields not listed below are permitted (the schema does
not set `additionalProperties: false`). This follows principle 6 — a new
field must be addable without breaking existing consumers. Required fields
and controlled enums are enforced; the shape of the object is not otherwise
closed.

| Field | Type | Required? | Allowed values | Why it exists |
|---|---|---|---|---|
| `schema_version` | string | Required | Semver, e.g. `0.2.0` | Lets a consumer reject or branch on a schema it doesn't understand yet, instead of guessing. |
| `record_id` | string | Required | ULID or UUIDv7 | A unique, sortable-by-time identifier, so records can be deduplicated and ordered without trusting `observed_at`. |
| `type` | string | Required | `liveness`, `conformance`, `attestation`, `outcome_report`, `interaction_witness` | Tells the consumer what kind of claim this is before it looks at the observation, since the types imply different evidentiary weight. An `outcome_report` and an `interaction_witness` must carry `interaction`. |
| `subject.kind` | string | Required | `supplier`, `service` | Keeps the record shape open to services later (principle 4) while scoping v0.2 usage to suppliers. |
| `subject.id` | string | Required | Any stable identifier; a DID or key fingerprint is preferred | The record must point at exactly one subject, and that pointer must survive the subject renaming itself. |
| `subject.display_name` | string | Optional | Free text | Human-readable label for audit UIs; never used for identity matching. |
| `subject.card_hash` | string | Optional | `sha256:<64 hex chars>` | Pins the exact capability card the subject published at observation time, so a later change to the card is detectable. |
| `subject.deployment_id` | string | Optional | Non-empty string | One subject can run several deployments; this says which one was observed, so a failure in one region is not read as a failure everywhere. |
| `observer.id` | string | Required | Any stable identifier | Identifies who is making the claim, since the record's credibility rests entirely on who signed it. |
| `observer.key_id` | string | Required | Ed25519 `did:key`, e.g. `did:key:z6Mk…` | Names the key that signed the record, so a verifier can get the public key from the record itself. It may equal `observer.id`. |
| `observer.admission_ref` | string | Optional | A reference into the admission layer, e.g. `admission:0xab12cd34` | Lets a consumer check that this observer was admitted to speak, without the evidence schema having to encode admission rules itself. |
| `interaction` | object | Required if `type` is `outcome_report` or `interaction_witness`; otherwise optional | Object with `ref`, and `witness` in an `outcome_report` | Ties an outcome report to one specific interaction, so a report cannot float free of the event it describes. |
| `interaction.ref` | string | Required in `interaction` | Non-empty string, e.g. a URN | Identifies the interaction. The observer that relayed the interaction assigns it. The witness record and every outcome report about that interaction carry the same value. |
| `interaction.witness` | string | Required if `type` is `outcome_report` | `sha256:<64 hex chars>` | The chain hash of the `interaction_witness` record for this interaction: sha256 of that record's canonical bytes, `signature` included. It lets a consumer find the witness record and confirm the report names exactly that record. |
| `claim.capability` | string | Required | One of the controlled capability list, or free text prefixed `x-` | Names the specific behavior being observed, using a shared vocabulary so one supplier is comparable to — and replaceable by — another. |
| `claim.declared_in` | string (URI) | Optional | Any URI | Points at the document where the subject described this capability, so the claim is traceable to its source. |
| `claim.declared_hash` | string | Optional but recommended | `sha256:<64 hex chars>` | Hashes the declared document at observation time, so a later change to that document is detectable even if the URL is reused. |
| `observation.observed_at` | string (date-time) | Required | RFC 3339, UTC, `Z` suffix, optional 3-digit fraction, e.g. `2026-07-25T08:15:00Z` | Anchors the claim to a specific instant, which is what makes the record falsifiable and auditable. |
| `observation.window.start` / `.end` | string (date-time) | Optional (both required if `window` present) | Same format as `observed_at` | Some observations summarize a period (e.g. uptime over a day) rather than an instant; the window says what period was summarized. |
| `observation.method` | string | Required | `http_probe`, `sandbox_selftest`, `transaction_outcome`, `peer_report`, `proxy_witness` | Tells the consumer how much to trust the result — a live transaction outcome and a peer's secondhand report carry different weight. `proxy_witness` means the observer relayed the interaction between the caller and the subject, and reports the final protocol state it saw (for example an A2A task state). It does not judge whether the answer was correct. |
| `observation.result` | string | Required | `fulfilled`, `failed`, `unreachable`, `inconclusive` | A closed outcome vocabulary is what lets a consumer automate policy over records instead of parsing free text. |
| `observation.measurements` | object | Optional | Free object; recommended keys `n_probes`, `n_success`, `p50_latency_ms`. A key ending in `_ms` is a duration in integer milliseconds | Carries method-specific detail without forcing the schema to enumerate every possible metric up front. |
| `observation.confidence` | string | Optional | `low`, `medium`, `high` | Lets an observer flag its own uncertainty (e.g. a single probe vs. a thousand) without the consumer having to infer it from `measurements`. |
| `prev` | string | Optional | `sha256:<64 hex chars>` | Chains this record to the observer's previous one (principle 5), so a missing or reordered record in the chain is detectable. |
| `signature_alg` | string | Required | `ed25519` | Names the algorithm used, so a verifier doesn't have to guess it from the signature's shape; kept as an enum of one so a future algorithm can be added without changing the field's meaning. |
| `signature` | string | Required | `base64:<base64>` | The signature by `observer.key_id` over the RFC 8785 canonical bytes of every other field; this is what makes the record non-repudiable and tamper-evident. |

## Encoding rules

These rules make the canonical bytes of a record unique, so two
implementations always sign and hash the same bytes.

- **Canonical form.** Signatures and `prev` hashes use the JSON
  Canonicalization Scheme, [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785).
- **No floats.** Every number is an integer in the range ±(2^53 − 1). A number
  token with a fraction or an exponent (`1.0`, `1e2`) is rejected, even when
  its value is a whole number. `-0` is read as `0`. Express ratios as counts
  (`n_success` of `n_probes`) and durations as integer milliseconds.
- **Timestamps.** RFC 3339 strings in UTC with a `Z` suffix and an optional
  fraction of exactly 3 digits. One instant therefore has one string.
- **Keys.** Every object key, at any depth, is printable ASCII (`0x20`–`0x7E`).
  This removes the UTF-16 ordering cases of RFC 8785.
- **Identifiers.** `subject.id`, `subject.deployment_id`, `observer.id`,
  `observer.admission_ref` and `interaction.ref` are printable ASCII. Consumers
  compare these values, so two spellings of one identifier must not exist.
- **Text values.** Every other string value must be in Unicode Normalization
  Form C (NFC). A parser must reject a string that is not NFC; it must not
  normalize it, because that changes the signed bytes. RFC 8785 keeps string
  bytes as given, so without this rule `caf\u00e9` and `cafe\u0301` are one
  text with two hashes. NFC of an assigned character is stable across Unicode
  versions; avoid characters newer than the Unicode version of the oldest
  runtime you must support.
- **Duplicate keys.** A parser must reject an object that has the same key
  twice. Parsers differ on which value wins, so a duplicate key lets two
  verifiers read different records under one signature.

JSON Schema cannot express three of these rules: it treats `1.0` as an
integer, never sees duplicate keys, and cannot test for NFC. A verifier must use a strict parser,
for example `parse_record` in `python/evidence_record.py`, before it validates
against the schema.

## Controlled capability list (start small)

`escrow.hold_and_release`, `payment.transfer`, `identity.verify`,
`storage.read`, `storage.write`, `translation.text`, `summarization.text`,
`scheduling.book`, `memory.store`, `data.query`

Anything else uses an `x-` prefix, for example `x-slum-detection`. The list
grows only by pull request. This is what makes one supplier replaceable by
another.

## What a record does not prove

A valid signature proves one thing: the holder of the `observer.key_id`
private key signed these exact canonical bytes. A record does **not** prove
any of the following.

- **That the subject is trustworthy.** A record is evidence, not a verdict
  (principle 1). The consumer's own policy turns evidence into a decision.
- **That the observation is true.** The observer can lie, make an error, or
  probe the wrong endpoint. The signature binds the observer to the claim; it
  does not make the claim correct.
- **That the observer may speak.** `admission_ref` is only a pointer. The
  consumer must resolve it and check that the admission is valid for
  `observed_at`.
- **That `observer.key_id` belongs to `observer.id`.** When the two differ,
  the binding between them must come from somewhere else, for example the
  admission record. The schema does not check it.
- **That the time is correct.** `observed_at` is the observer's own claim. No
  trusted clock is involved.
- **That the chain is complete.** `prev` shows that a record follows another
  record. It cannot show that the observer published every record, or that
  it keeps only one chain.
- **That the interaction took place.** An `interaction_witness` record is
  the relaying observer's signed claim that it did. A consumer must decide
  whether it trusts that observer. An `outcome_report` proves only that its
  author names that witness record.
- **That an outcome report is true.** The reporter and the subject can agree
  to make real calls to each other and report them as good. A witness makes
  that cost real calls; it does not stop it.
- **That the subject behaves the same elsewhere.** A record covers one
  capability, one deployment (if `deployment_id` is set), and one moment or
  window.

## Threats

Each entry gives the attack, what the format does about it, and what it
leaves to the consumer.

| Threat | Attack | Mitigation in the format | Left to the consumer |
|---|---|---|---|
| Key compromise | An attacker who has the observer's key signs false records. | None after the fact. `key_id` names the key, so all records from one key can be found. | Key revocation, and rejection of records signed after the compromise. The format has no revocation mechanism yet. |
| Sybil observers | One party creates many observer keys to make one opinion look like many. | `admission_ref` points to an admission layer that can limit who observes. | Admission policy, and a minimum count of *independent* observers. |
| Collusion between subject and observer | An admitted observer signs good records for a subject that pays it. | Principle 2 stops the subject from signing about itself. Nothing stops a colluding third party. | Diverse observers, and comparison of their records for the same subject. |
| Self-certification | A subject observes itself under a second identity. | `subject.id` and `observer.id` should differ. The schema cannot detect a second identity. | Admission checks on who controls each identity. |
| Replay | An old valid record is shown again as current. | `record_id` is unique, and `observed_at` dates the record. | Rejection of duplicate `record_id` values, and a freshness window on `observed_at`. |
| Equivocation (chain fork) | An observer keeps two chains and shows each consumer a different one. | `prev` makes each chain tamper-evident, but two chains can both be valid. | Publication in a shared append-only log, and a check that one key never signs two records with the same `prev`. |
| Truncation and omission | An observer leaves out bad records, or stops its chain before them. | `prev` exposes a gap inside the part of a chain that a consumer sees. | Comparison with a log, and the treatment of silence as missing evidence, not as good evidence. |
| False timestamps | An observer back-dates or post-dates `observed_at`. | One canonical timestamp form, so the value cannot be changed after signing. | Comparison with log inclusion time or with other observers. |
| Swap of the declared document or card | The subject changes its capability document or card after the observation, but keeps the same URL. | `claim.declared_hash` and `subject.card_hash` pin the exact bytes that were observed. | Fetching the document and comparing the hash. |
| Lying proxy witness | An observer that sits between the parties (`proxy_witness`) misreports the interaction, or reports one that never took place. | `interaction` ties the report to one named interaction. | Corroboration from the other party or from other witnesses. Check an `outcome_report` against its witness record (see "Binding an outcome report"). |
| Canonicalization differences | Two implementations make different bytes from one record. One verifier accepts a signature and another rejects it, or both read different content. | RFC 8785, integers only, ASCII keys, and rejection of duplicate keys at parse time. `vectors/` lets implementations check that they agree. | A strict parser. Schema validation alone does not catch `1.0` or duplicate keys. |
| Downgrade or confusion of algorithm | An attacker changes `signature_alg` to a weaker algorithm. | `signature_alg` is inside the signed bytes, and its enum has only `ed25519`. | Rejection of any algorithm that the verifier does not support. |

## Binding an outcome report

Two records describe one interaction:

1. `interaction_witness`, signed by the observer that relayed the call
   (method `proxy_witness`). It carries `interaction.ref`.
2. `outcome_report`, signed by the caller. It carries the same
   `interaction.ref`, and `interaction.witness` is the chain hash of record 1.

A consumer treats an outcome report as interaction-bound only if all of these
hold. `check_outcome_report` in the Python reference applies them:

- Each record's signature verifies under its own `observer.key_id`, and in
  each record the observer is not the subject.
- `interaction.witness` in the report equals the chain hash of the witness
  record.
- Both records have the same `interaction.ref` and the same `subject.id`.
- The two records have different signing keys. A reporter cannot be its own
  witness.

A report that fails these checks is not invalid; it is unbound, and a
consumer should weight it as an unverified claim.
