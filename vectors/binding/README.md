# Binding vectors

Each file tests one rule of "Binding an outcome report" in `SPEC.md`: either
the honest case, or one attack that the rule must stop. Another implementation
conforms when it gives the same result for every file.

## Files

- `keys.json`: the signing keys. Each seed is
  `sha256("agent-evidence-schema/binding/" + name)`, so anyone can rebuild them.
- `NN-*.json`: one case each. `scripts/gen_binding_vectors.py` writes them;
  do not edit them by hand.

## Case format

`kind: "check"` cases have one `report`, one `witness` and the consumer's
`trusted_proxies` (did:key strings). The expected result is:

- `{"bound": true}`: no failure codes.
- `{"bound": false, "includes": "<code>"}`: the failure codes include this code.
  Other codes may also appear.

`kind: "select"` cases have lists of `reports` and `witnesses`. The expected
result `bound_record_ids` lists the `record_id` of every bound report, sorted.
At most one report is bound per witness.

The failure codes are the ones in the table in `SPEC.md`.

## Schema validity

Every record is schema-valid, except in `05-witness-wrong-method`,
`06-witness-without-caller`, `25-rating-result-not-in-enum`,
`27-no-capability-on-either-side`, `29-rating-adds-null-deployment`,
`30-null-ref-on-both-sides`, `31-number-ref-and-boolean-ref` and
`33-oversized-did-key`, where the
attack itself breaks the schema, and in `26-malformed-records-do-not-break-selection`,
which holds records of the wrong shape on purpose. A
consumer must still apply the binding rules to records that it did not
schema-check.
