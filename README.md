# Evidence Record

> Status: draft v0.2, not stable.

A signed statement from one observer about one subject, at one time.

## Design summary

An evidence record is a small, signed fact: at a given time, one observer ran
one kind of check against one subject and got one of a fixed set of results.
It carries no opinion about whether the subject is trustworthy — that judgment
belongs to whoever consumes the record and applies their own policy. Records
are produced continuously by observers, chained together with `prev` so that
gaps and edits in an observer's history are detectable, and versioned so that
the schema can grow by addition rather than by breaking change. The same
shape works for a single liveness probe and for a report on the outcome of
one interaction; only `type`, `observation.method`, and the claim change.

## Six principles

1. **Evidence, not verdicts.** A record says what an observer saw. It does not
   say "trust this supplier". The consumer applies its own policy.
2. **The observer signs. The subject cannot.** A subject cannot issue evidence
   about itself. This removes self-certification.
3. **Admission decides which observers count.** The evidence layer does not
   answer "who may speak". A separate admission layer answers it.
4. **Suppliers first, services later.** `subject.kind` starts with `supplier`.
   The same record shape serves `service` later. No schema change is
   necessary.
5. **Append-only and hash-chained.** Each observer chains its records. Anyone
   can audit the chain. This follows the transparency-log pattern (RFC 6962).
6. **Versioned from day one.** A new field is cheap. A change to the meaning
   of an old field is expensive.

## How this composes with admission

Evidence and admission are deliberately separate layers with a single point
of contact: `observer.admission_ref`.

- The admission layer decides **who is allowed to observe** — which
  identities are admitted as monitors, and under what terms.
- This schema decides **what an admission is worth** — a specific, signed,
  time-stamped, falsifiable claim about a subject's behavior.

A consumer combines both: it resolves `observer.admission_ref` to check the
observer is currently admitted, then reads the evidence record's
`observation` to see what that observer actually witnessed. Neither layer
needs to know the other's internals. The admission layer can change its
rules, and this schema can add record types, without either forcing a change
on the other.

## Repository layout

- `SPEC.md` — the expanded field table.
- `schema/evidence-record-v0.2.json` — JSON Schema (draft 2020-12).
- `examples/` — valid records; `examples/invalid/` — records that fail
  validation, with the fault explained in that directory's `README.md`.
- `vectors/` — language-neutral test vectors with fixed keys; see
  `vectors/README.md`.
- `python/evidence_record.py` — strict parsing, RFC 8785 canonicalization,
  signing, verification, chain hashing.
- `OPEN_QUESTIONS.md` — unresolved design questions.

## Quick start

```
pip install "cryptography>=42.0" "jsonschema>=4.20" "rfc8785>=0.1.4" "pytest>=8.0"
python -m pytest -q

# Check signatures and the observer-is-not-subject rule:
python python/evidence_record.py verify examples/*.json

# Check that a rating is bound to a call witnessed by a proxy you trust:
python python/evidence_record.py bind \
  examples/outcome-report-supplier.json \
  examples/interaction-witness-supplier.json \
  --trust did:key:z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw
```

In code:

```python
from evidence_record import parse_record, check_record, check_outcome_report, bound_reports

record = parse_record(open("record.json", "rb").read())  # strict parse
failures = check_record(record)                           # [] means OK
```

`check_record` and `check_outcome_report` do not validate the JSON Schema.
Validate against `schema/evidence-record-v0.2.json` as well.

## License

Apache-2.0. See LICENSE.
