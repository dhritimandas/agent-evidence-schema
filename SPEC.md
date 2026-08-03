# Evidence Record — field specification

Schema version `0.1.0`. Enforced in `schema/evidence-record-v0.1.json`.

A note on strictness: fields not listed below are permitted (the schema does
not set `additionalProperties: false`). This follows principle 6 — a new
field must be addable without breaking existing consumers. Required fields
and controlled enums are enforced; the shape of the object is not otherwise
closed.

| Field | Type | Required? | Allowed values | Why it exists |
|---|---|---|---|---|
| `schema_version` | string | Required | Semver, e.g. `0.1.0` | Lets a consumer reject or branch on a schema it doesn't understand yet, instead of guessing. |
| `record_id` | string | Required | ULID or UUIDv7 | A unique, sortable-by-time identifier, so records can be deduplicated and ordered without trusting `observed_at`. |
| `type` | string | Required | `liveness`, `conformance`, `attestation`, `vouch` | Tells the consumer what kind of claim this is before it looks at the observation, since the four types imply different evidentiary weight. |
| `subject.kind` | string | Required | `supplier`, `service` | Keeps the record shape open to services later (principle 4) while scoping v0.1 usage to suppliers. |
| `subject.id` | string | Required | Any stable identifier; a DID or key fingerprint is preferred | The record must point at exactly one subject, and that pointer must survive the subject renaming itself. |
| `subject.display_name` | string | Optional | Free text | Human-readable label for audit UIs; never used for identity matching. |
| `observer.id` | string | Required | Any stable identifier | Identifies who is making the claim, since the record's credibility rests entirely on who signed it. |
| `observer.attestation_ref` | string | Optional | A reference into the attestation system, e.g. `attested_peering:0xab12cd34` | Lets a consumer check that this observer was admitted to speak, without the evidence schema having to encode admission rules itself. |
| `claim.capability` | string | Required | One of the controlled capability list, or free text prefixed `x-` | Names the specific behavior being observed, using a shared vocabulary so one supplier is comparable to — and replaceable by — another. |
| `claim.declared_in` | string (URI) | Optional | Any URI | Points at the document where the subject described this capability, so the claim is traceable to its source. |
| `claim.declared_hash` | string | Optional but recommended | `sha256:<64 hex chars>` | Hashes the declared document at observation time, so a later change to that document is detectable even if the URL is reused. |
| `observation.observed_at` | string (date-time) | Required | RFC 3339, UTC | Anchors the claim to a specific instant, which is what makes the record falsifiable and auditable. |
| `observation.window.start` / `.end` | string (date-time) | Optional (both required if `window` present) | RFC 3339, UTC | Some observations summarize a period (e.g. uptime over a day) rather than an instant; the window says what period was summarized. |
| `observation.method` | string | Required | `http_probe`, `sandbox_selftest`, `transaction_outcome`, `peer_report` | Tells the consumer how much to trust the result — a live transaction outcome and a peer's secondhand report carry different weight. |
| `observation.result` | string | Required | `fulfilled`, `failed`, `unreachable`, `inconclusive` | A closed outcome vocabulary is what lets a consumer automate policy over records instead of parsing free text. |
| `observation.measurements` | object | Optional | Free object; recommended keys `n_probes`, `uptime_ratio`, `p50_latency_ms` | Carries method-specific detail without forcing the schema to enumerate every possible metric up front. |
| `observation.confidence` | string | Optional | `low`, `medium`, `high` | Lets an observer flag its own uncertainty (e.g. a single probe vs. a thousand) without the consumer having to infer it from `measurements`. |
| `prev` | string | Optional | `sha256:<64 hex chars>` | Chains this record to the observer's previous one (principle 5), so a missing or reordered record in the chain is detectable. |
| `signature_alg` | string | Required | `ed25519` | Names the algorithm used, so a verifier doesn't have to guess it from the signature's shape; kept as an enum of one so a future algorithm can be added without changing the field's meaning. |
| `signature` | string | Required | `base64:<base64>` | The observer's signature over the canonical JSON of every other field; this is what makes the record non-repudiable and tamper-evident. |

## Controlled capability list (start small)

`escrow.hold_and_release`, `payment.transfer`, `identity.verify`,
`storage.read`, `storage.write`, `translation.text`, `summarization.text`,
`scheduling.book`, `memory.store`, `data.query`

Anything else uses an `x-` prefix, for example `x-slum-detection`. The list
grows only by pull request. This is what makes one supplier replaceable by
another.
