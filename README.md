# Evidence Record

> Status: draft v0.1, not stable.

A signed statement from one observer about one subject, at one time.

## Design summary

An evidence record is a small, signed fact: at a given time, one observer ran
one kind of check against one subject and got one of a fixed set of results.
It carries no opinion about whether the subject is trustworthy — that judgment
belongs to whoever consumes the record and applies their own policy. Records
are produced continuously by observers, chained together with `prev` so that
gaps and edits in an observer's history are detectable, and versioned so that
the schema can grow by addition rather than by breaking change. The same
shape works for a single liveness probe and for a peer vouching for another
supplier's capability; only `type`, `observation.method`, and the claim
change.

## Six principles

1. **Evidence, not verdicts.** A record says what an observer saw. It does not
   say "trust this supplier". The consumer applies its own policy.
2. **The observer signs. The subject cannot.** A subject cannot issue evidence
   about itself. This removes self-certification.
3. **Attestation decides which observers count.** The evidence layer does not
   answer "who may speak". The attestation layer answers it. (Andre's
   `attested_peering`.)
4. **Suppliers first, services later.** `subject.kind` starts with `supplier`.
   The same record shape serves `service` later. No schema change is
   necessary.
5. **Append-only and hash-chained.** Each observer chains its records. Anyone
   can audit the chain. This follows the transparency-log pattern (RFC 6962).
6. **Versioned from day one.** A new field is cheap. A change to the meaning
   of an old field is expensive.

## How this composes with `attested_peering`

Evidence and attestation are deliberately separate layers with a single point
of contact: `observer.attestation_ref`.

- `attested_peering` decides **who is allowed to observe** — which identities
  are admitted as monitors, and under what terms.
- This schema decides **what an admission is worth** — a specific, signed,
  time-stamped, falsifiable claim about a subject's behavior.

A consumer combines both: it resolves `observer.attestation_ref` against
`attested_peering` to check the observer is currently admitted, then reads the
evidence record's `observation` to see what that observer actually witnessed.
Neither layer needs to know the other's internals. `attested_peering` can
change its admission rules, and this schema can add record types, without
either forcing a change on the other. The open question of whether
`attestation_ref`'s format matches what `attested_peering` emits is tracked in
[OPEN_QUESTIONS.md](OPEN_QUESTIONS.md).

## Repository layout

- `SPEC.md` — the expanded field table.
- `schema/evidence-record-v0.1.json` — JSON Schema (draft 2020-12).
- `examples/` — valid records; `examples/invalid/` — records that fail
  validation, with the fault explained in that directory's `README.md`.
- `python/evidence_record.py` — canonicalization, signing, verification,
  chain hashing.
- `OPEN_QUESTIONS.md` — unresolved design questions for Andre.
