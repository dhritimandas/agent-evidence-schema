# Invalid examples

JSON has no comment syntax, so the fault for each file is explained here instead.

- **missing-required-field.json** — a copy of `liveness-supplier.json` with the
  `signature` field deleted. `signature` is required on every record; the schema
  must reject a record that was never (or is no longer) signed.
- **bad-enum-value.json** — a copy of `conformance-supplier.json` with
  `observation.result` set to `"success"`, which is not in the controlled enum
  (`fulfilled`, `failed`, `unreachable`, `inconclusive`). Free-text results would
  make consumer policy un-automatable.
- **bad-timestamp.json** — a copy of `liveness-supplier.json` with
  `observation.observed_at` set to `"2026-07-25 08:15:00+02:00"`. Timestamps
  must be RFC 3339 in UTC with a `Z` suffix, so one instant has one string.
- **non-ascii-key.json** — a copy of `liveness-supplier.json` with a
  `measurements` key that contains `é`. Every object key, at any depth, must be
  printable ASCII.
- **fractional-number.json** — a copy of `liveness-supplier.json` with
  `measurements.n_success` set to `497.5`. No number in a record may have a
  fraction. (A whole-number float such as `497.0` passes JSON Schema; the
  strict parser `parse_record` rejects it.)
- **string-duration.json** — a copy of `liveness-supplier.json` with
  `measurements.p50_latency_ms` set to the string `"45"`. A key that ends in
  `_ms` is a duration and must be a non-negative integer.
- **outcome-report-missing-interaction.json** — a copy of
  `outcome-report-supplier.json` with `interaction` deleted. An
  `outcome_report` must name the interaction it reports on.
- **bad-key-id.json** — a copy of `liveness-supplier.json` with
  `observer.key_id` set to a `did:web`. The signing key must be an Ed25519
  `did:key`, so a verifier can get the public key from the record alone.
- **outcome-report-missing-witness.json** — a copy of
  `outcome-report-supplier.json` with `interaction.witness` deleted. An
  `outcome_report` must name the witness record of its interaction.
- **interaction-witness-wrong-method.json** — a copy of
  `interaction-witness-supplier.json` with `observation.method` set to
  `peer_report`. An `interaction_witness` must use the `proxy_witness` method.
- **interaction-witness-missing-caller.json** — a copy of
  `interaction-witness-supplier.json` with `interaction.caller` deleted. An
  `interaction_witness` must name the caller that started the interaction.
