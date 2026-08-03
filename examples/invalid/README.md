# Invalid examples

JSON has no comment syntax, so the fault for each file is explained here instead.

- **missing-required-field.json** — a copy of `liveness-supplier.json` with the
  `signature` field deleted. `signature` is required on every record; the schema
  must reject a record that was never (or is no longer) signed.
- **bad-enum-value.json** — a copy of `conformance-supplier.json` with
  `observation.result` set to `"success"`, which is not in the controlled enum
  (`fulfilled`, `failed`, `unreachable`, `inconclusive`). Free-text results would
  make consumer policy un-automatable.
