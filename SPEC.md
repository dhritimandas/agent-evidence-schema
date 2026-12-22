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
  the relaying observer's signed claim that it did. It is evidence only for a
  consumer that trusts that observer's key (see "Binding an outcome report").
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

### Goal

A consumer counts a rating as **bound** only if a proxy that the consumer
trusts signed a witness of a finished interaction between the rating's signer,
as caller, and the rated subject, and the rating names that witness exactly.
Every identity in this check is a signing key. Free-text fields such as
`observer.id` are never used to decide who someone is.

### Records

1. `interaction_witness`, signed by the proxy that relayed the call (method
   `proxy_witness`). It carries `interaction.ref` and `interaction.caller`,
   the did:key of the party that started the interaction. A proxy writes one
   witness record per interaction, at the first final state it sees; later
   reads of that state add no record.
2. `outcome_report`, signed by the caller. It carries the same
   `interaction.ref`, and `interaction.witness` is the chain hash of record 1.

### Rules

The consumer supplies a non-empty set of trusted proxy keys. With an empty
set, nothing is bound. `check_outcome_report` returns a list of failure codes;
an empty list means bound.

| Code | Rule |
|---|---|
| `report_invalid`, `witness_invalid` | The record is an object, its signature verifies under its own `observer.key_id` (canonical base64 only), and that key is not its `subject.id`. |
| `report_type`, `witness_type` | The types are `outcome_report` and `interaction_witness`. |
| `witness_method` | The witness method is `proxy_witness`. |
| `witness_untrusted` | The witness signing key is in the consumer's trusted set. |
| `caller_missing` | The witness names a caller, as a did:key. |
| `caller_mismatch` | The report signing key is that caller. |
| `reporter_is_witness` | The report signing key is not the witness signing key. |
| `witness_hash_mismatch` | `interaction.witness` in the report is the chain hash of the witness. |
| `interaction_mismatch` | Both records have the same `interaction.ref`, and it is a string. |
| `subject_mismatch` | Both records have the same `subject.id`, `card_hash` and `deployment_id`, each a string. A field absent from the witness must be absent from the report (null is not absent). |
| `capability_mismatch` | The witness has a `claim.capability` string, and the report has the same one. |
| `interaction_incomplete` | The witness result is `fulfilled` or `failed`. `unreachable` and `inconclusive` mean the call did not finish. |
| `report_result_unknown` | The report result is one of `fulfilled`, `failed`, `unreachable`, `inconclusive`. |
| `result_contradicts_witness` | The report does not say `fulfilled` when the witness says `failed`. |
| `report_before_witness` | Both `observed_at` values match the schema timestamp form and are real dates (year 0001 or later), and the report's is not earlier than the witness's. |

One witness binds at most one rating. `bound_reports` takes many reports and
witnesses and returns at most one report per witness. If a caller signs two
different reports for one witness, neither is bound.

### Attacks these rules stop

Each line is a test in `vectors/binding/`.

| Attack | Stopped by |
|---|---|
| A party that did not make the call signs a rating and names a real witness. | `caller_mismatch` |
| That party also copies the caller into its free-text `observer.id`. | `caller_mismatch` (only keys count) |
| An attacker makes its own "proxy" key and witnesses a call that never happened. | `witness_untrusted` |
| A trusted proxy key signs a witness with another method. | `witness_method` |
| A witness with no caller is used by anyone. | `caller_missing` |
| A real witness for one capability backs a rating for another. | `capability_mismatch` |
| A rating says `fulfilled` for a call the proxy saw fail. | `result_contradicts_witness` |
| A witness of a call that never finished backs a rating. | `interaction_incomplete` |
| A rating is dated before the call it rates. | `report_before_witness` |
| A rating names another subject than the witness. | `subject_mismatch` |
| A witness is changed after signing. | `witness_invalid` |
| The trusted proxy also rates the call. | `reporter_is_witness` |
| The subject calls itself through the proxy and rates itself with its own key. | `report_invalid` |
| A rating claims a deployment or card the proxy did not record. | `subject_mismatch` |
| A third party sends records with wrong shapes to make the check fail for everyone. | `bound_reports` skips them and does not raise |
| A rating is checked against a witness it does not name. | `witness_hash_mismatch` |
| A rating names the right witness but another interaction. | `interaction_mismatch` |
| A caller signs many ratings for one call. | `bound_reports` keeps none |
| A third party resends a rating with its base64 signature spelled another way, to cancel it. | `report_invalid`: only the canonical base64 spelling verifies |

### What binding does not stop

- **A trusted proxy that lies.** The consumer chooses which proxy keys to
  trust.
- **Two colluding parties that make real calls through a trusted proxy and
  rate each other.** Binding makes each rating cost a real call; it does not
  stop paid-for calls.
- **A subject that calls itself with a second key.** The proxy sees two
  different keys, so this is the same case as two colluding parties.
- **A rating that is false about quality.** The proxy sees that the call
  finished, not whether the answer was good.

A rating that is not bound is not invalid. A consumer should weight it as an
unverified claim.
