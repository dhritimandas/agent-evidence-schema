# Evidence Record — draft v0.1

A signed statement from one observer about one subject, at one time.

## Six principles

1. **Evidence, not verdicts.** A record says what an observer saw. It does not say
   "trust this supplier". The consumer applies its own policy.
2. **The observer signs. The subject cannot.** A subject cannot issue evidence about
   itself. This removes self-certification.
3. **Attestation decides which observers count.** The evidence layer does not answer
   "who may speak". The attestation layer answers it. (Andre's attested_peering.)
4. **Suppliers first, services later.** `subject.kind` starts with `supplier`. The same
   record shape serves `service` later. No schema change is necessary.
5. **Append-only and hash-chained.** Each observer chains its records. Anyone can audit
   the chain. This follows the transparency-log pattern (RFC 6962).
6. **Versioned from day one.** A new field is cheap. A change to the meaning of an old
   field is expensive.

## The record

```json
{
  "schema_version": "0.1.0",
  "record_id": "01JZQ8F2M4K7X9V3B5N6R8T0Y2",
  "type": "conformance",

  "subject": {
    "kind": "supplier",
    "id": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
    "display_name": "KaJota Labs"
  },

  "observer": {
    "id": "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
    "attestation_ref": "attested_peering:0xab12cd34"
  },

  "claim": {
    "capability": "escrow.hold_and_release",
    "declared_in": "https://example.com/skill.md",
    "declared_hash": "sha256:9f2b7c1e..."
  },

  "observation": {
    "observed_at": "2026-07-25T08:15:00Z",
    "window": { "start": "2026-07-24T08:00:00Z", "end": "2026-07-25T08:00:00Z" },
    "method": "http_probe",
    "result": "fulfilled",
    "measurements": {
      "n_probes": 240,
      "uptime_ratio": 0.987,
      "p50_latency_ms": 72
    },
    "confidence": "high"
  },

  "prev": "sha256:1c4d5e6f...",
  "signature_alg": "ed25519",
  "signature": "base64:MEUCIQD..."
}
```

## Field rules

| Field | Rule |
|---|---|
| `schema_version` | Required. Semantic version of this schema. |
| `record_id` | Required. Unique. ULID or UUIDv7. |
| `type` | Required. One of: `liveness`, `conformance`, `attestation`, `vouch`. |
| `subject.kind` | Required. One of: `supplier`, `service`. |
| `subject.id` | Required. A stable identifier. Prefer a DID or a key fingerprint. |
| `observer.id` | Required. The identity of the monitor. |
| `observer.attestation_ref` | Optional. Points to the attestation that admitted this observer. |
| `claim.capability` | Required. From the controlled list below, or free text with a `x-` prefix. |
| `claim.declared_in` | Optional. The URL of the document that made the claim. |
| `claim.declared_hash` | Optional but recommended. A hash of that document at observation time. It detects a changed description. |
| `observation.observed_at` | Required. RFC 3339, UTC. |
| `observation.method` | Required. One of: `http_probe`, `sandbox_selftest`, `transaction_outcome`, `peer_report`. |
| `observation.result` | Required. One of: `fulfilled`, `failed`, `unreachable`, `inconclusive`. |
| `observation.measurements` | Optional. Free object. Recommended keys are shown above. |
| `observation.confidence` | Optional. `low`, `medium`, or `high`. |
| `prev` | Optional. Hash of this observer's previous record. |
| `signature` | Required. Over the canonical JSON of all other fields. |

## Controlled capability list (start small)

`escrow.hold_and_release`, `payment.transfer`, `identity.verify`,
`storage.read`, `storage.write`, `translation.text`, `summarization.text`,
`scheduling.book`, `memory.store`, `data.query`

Anything else uses an `x-` prefix, for example `x-slum-detection`.
The list grows only by pull request. This is what makes one supplier replaceable
by another.

## Open questions for Andre

1. Does `attestation_ref` match the identifier that `attested_peering` already uses?
2. Who publishes the log? One log per observer, or one shared log?
3. What is the minimum count of independent observers before a consumer should act?
4. How does a supplier contest a record? Is there a `dispute` record type?
5. Does hardware attestation enter as a separate `type`, or as a field on `observer`?
