"""Tests for the evidence record schema and canonicalization/signing helpers."""

import json
from pathlib import Path

import jsonschema
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import evidence_record
from evidence_record import (
    RecordParseError,
    canonical_bytes,
    chain_hash,
    parse_record,
    sign_record,
    verify_record,
)

ROOT = Path(__file__).parent.parent
SCHEMA_PATH = ROOT / "schema" / "evidence-record-v0.2.json"
EXAMPLES_DIR = ROOT / "examples"
INVALID_DIR = EXAMPLES_DIR / "invalid"

SCHEMA = json.loads(SCHEMA_PATH.read_text())
VALID_EXAMPLE_PATHS = sorted(EXAMPLES_DIR.glob("*.json"))
INVALID_EXAMPLE_PATHS = sorted(INVALID_DIR.glob("*.json"))


@pytest.fixture(scope="module")
def validator():
    jsonschema.Draft202012Validator.check_schema(SCHEMA)
    return jsonschema.Draft202012Validator(SCHEMA)


@pytest.mark.parametrize("path", VALID_EXAMPLE_PATHS, ids=lambda p: p.name)
def test_valid_examples_validate(validator, path):
    record = parse_record(path.read_text())
    validator.validate(record)


@pytest.mark.parametrize("path", INVALID_EXAMPLE_PATHS, ids=lambda p: p.name)
def test_invalid_examples_fail(validator, path):
    # Plain json.loads, so that the schema alone is tested.
    record = json.loads(path.read_text())
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(record)


def test_sign_then_verify_succeeds():
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    record = json.loads((EXAMPLES_DIR / "liveness-supplier.json").read_text())
    del record["signature"]
    del record["signature_alg"]

    signed = sign_record(record, private_key)

    assert verify_record(signed, public_key) is True


def test_modified_record_fails_verification():
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    record = json.loads((EXAMPLES_DIR / "liveness-supplier.json").read_text())
    del record["signature"]
    del record["signature_alg"]

    signed = sign_record(record, private_key)
    tampered = {**signed, "observation": {**signed["observation"], "result": "failed"}}

    assert verify_record(tampered, public_key) is False


def test_canonical_bytes_stable_across_key_order():
    a = {"type": "liveness", "subject": {"kind": "supplier", "id": "x"}}
    b = {"subject": {"id": "x", "kind": "supplier"}, "type": "liveness"}

    assert canonical_bytes(a) == canonical_bytes(b)


def test_canonical_bytes_has_no_whitespace():
    record = {"b": 1, "a": [1, 2, 3]}

    assert canonical_bytes(record) == b'{"a":[1,2,3],"b":1}'


def test_chain_hash_is_sha256_of_canonical_bytes():
    record = {"a": 1}

    result = chain_hash(record)

    assert result.startswith("sha256:")
    assert len(result) == len("sha256:") + 64


@pytest.mark.parametrize(
    "text",
    [
        '{"a": 1.0}',
        '{"a": 1e2}',
        '{"a": 1E2}',
        '{"a": NaN}',
        '{"a": -Infinity}',
        '{"a": 1, "a": 2}',
        '{"o": {"b": 1, "b": 1}}',
        "[1, 2]",
    ],
)
def test_parse_record_rejects(text):
    with pytest.raises(RecordParseError):
        parse_record(text)


def test_parse_record_reads_negative_zero_as_zero():
    record = parse_record('{"a": -0}')

    assert canonical_bytes(record) == b'{"a":0}'


def test_canonical_bytes_rejects_floats():
    with pytest.raises(RecordParseError):
        canonical_bytes({"m": {"x": [1, 2.0]}})


@pytest.mark.parametrize("key", ["a\n", "\u00e9", "\U0001f600", ""])
def test_schema_rejects_non_printable_ascii_keys(validator, key):
    record = parse_record((EXAMPLES_DIR / "liveness-supplier.json").read_text())
    record["observation"]["measurements"][key] = 1

    with pytest.raises(jsonschema.ValidationError):
        validator.validate(record)


@pytest.mark.parametrize(
    "timestamp",
    ["2026-07-25T08:15:00Z\n", "2026-07-25T08:15:00.1Z", "2026-13-01T00:00:00Z"],
)
def test_schema_rejects_bad_timestamps(validator, timestamp):
    record = parse_record((EXAMPLES_DIR / "liveness-supplier.json").read_text())
    record["observation"]["observed_at"] = timestamp

    with pytest.raises(jsonschema.ValidationError):
        validator.validate(record)


@pytest.mark.parametrize("value", [2**53, -(2**53)])
def test_schema_rejects_integers_outside_safe_range(validator, value):
    record = parse_record((EXAMPLES_DIR / "liveness-supplier.json").read_text())
    record["observation"]["measurements"]["n_probes"] = value

    with pytest.raises(jsonschema.ValidationError):
        validator.validate(record)


@pytest.mark.parametrize(
    "signature", ["base64:!!!not-base64", "base64:AAAA", 123, None, ""]
)
def test_verify_record_returns_false_on_a_malformed_signature(signature):
    key = Ed25519PrivateKey.generate()
    record = {"a": 1, "signature_alg": "ed25519", "signature": signature}
    assert evidence_record.verify_record(record, key.public_key()) is False


def test_did_key_round_trip():
    key = Ed25519PrivateKey.generate().public_key()
    did = evidence_record.did_key_from_public_key(key)
    decoded = evidence_record.public_key_from_did_key(did)
    assert evidence_record.did_key_from_public_key(decoded) == did


@pytest.mark.parametrize(
    "did", ["did:web:example.com", "did:key:z0OIl", "did:key:z6Mk", 7]
)
def test_public_key_from_did_key_rejects(did):
    with pytest.raises(ValueError):
        evidence_record.public_key_from_did_key(did)


@pytest.mark.parametrize(
    "path", sorted((ROOT / "examples").glob("*.json")), ids=lambda p: p.name
)
def test_check_record_passes_the_valid_examples(path):
    assert (
        evidence_record.check_record(evidence_record.parse_record(path.read_bytes()))
        == []
    )


def _signed_by(key, subject_id="did:key:zSubject"):
    did = evidence_record.did_key_from_public_key(key.public_key())
    record = {"subject": {"id": subject_id}, "observer": {"id": did, "key_id": did}}
    return evidence_record.sign_record(record, key), did


def test_check_record_rejects_a_changed_record():
    record, _ = _signed_by(Ed25519PrivateKey.generate())
    record["subject"] = {"id": "did:key:zSomeoneElse"}
    assert evidence_record.check_record(record) == [
        "signature does not verify under observer.key_id"
    ]


def test_check_record_rejects_a_key_id_that_did_not_sign():
    record, _ = _signed_by(Ed25519PrivateKey.generate())
    other = evidence_record.did_key_from_public_key(
        Ed25519PrivateKey.generate().public_key()
    )
    record["observer"] = {**record["observer"], "key_id": other}
    assert (
        "signature does not verify under observer.key_id"
        in evidence_record.check_record(record)
    )


def test_check_record_rejects_a_subject_that_signs_its_own_record():
    key = Ed25519PrivateKey.generate()
    did = evidence_record.did_key_from_public_key(key.public_key())
    record, _ = _signed_by(key, subject_id=did)
    assert evidence_record.check_record(record) == [
        "the observer is the subject: a subject cannot sign its own record"
    ]


def test_cli_verifies_examples_and_fails_an_edited_copy(tmp_path):
    good = ROOT / "examples" / "outcome-report-supplier.json"
    bad = tmp_path / "edited.json"
    bad.write_text(good.read_text().replace('"fulfilled"', '"failed"'))
    assert evidence_record._main(["verify", str(good)]) == 0
    assert evidence_record._main(["verify", str(bad)]) == 1
    assert evidence_record._main([]) == 2


REPORT_PATH = EXAMPLES_DIR / "outcome-report-supplier.json"
WITNESS_PATH = EXAMPLES_DIR / "interaction-witness-supplier.json"


def _pair():
    return parse_record(REPORT_PATH.read_bytes()), parse_record(
        WITNESS_PATH.read_bytes()
    )


def test_outcome_report_example_is_bound_to_its_witness():
    report, witness = _pair()
    assert evidence_record.check_outcome_report(report, witness) == []
    assert evidence_record._main(["bind", str(REPORT_PATH), str(WITNESS_PATH)]) == 0


def test_a_report_is_not_bound_to_a_different_witness():
    report, witness = _pair()
    other = sign_record(
        {k: v for k, v in witness.items() if k != "signature"}
        | {"record_id": "01J9ZR5G3A7Q2W8E4R6T1Y9N0Q"},
        Ed25519PrivateKey.from_private_bytes(
            bytes.fromhex(
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
            )
        ),
    )
    assert evidence_record.check_record(other) == []
    assert evidence_record.check_outcome_report(report, other) == [
        "report.interaction.witness is not the hash of the witness record"
    ]


def test_a_reporter_cannot_be_its_own_witness():
    key = Ed25519PrivateKey.generate()
    did = evidence_record.did_key_from_public_key(key.public_key())
    observer = {"id": did, "key_id": did}
    base = {"subject": {"id": "did:key:zSubject"}, "observer": observer}
    witness = sign_record(
        base | {"type": "interaction_witness", "interaction": {"ref": "r"}}, key
    )
    report = sign_record(
        base
        | {
            "type": "outcome_report",
            "interaction": {"ref": "r", "witness": chain_hash(witness)},
        },
        key,
    )
    assert evidence_record.check_outcome_report(report, witness) == [
        "the reporter is its own witness"
    ]


def test_a_report_about_another_subject_or_interaction_is_not_bound():
    report, witness = _pair()
    moved = {**witness, "subject": {**witness["subject"], "id": "did:key:zOther"}}
    failures = evidence_record.check_outcome_report(report, moved)
    assert "the two records name different subjects" in failures
    assert "witness: signature does not verify under observer.key_id" in failures


def test_cross_language_hash_from_nandatown_issue_372():
    # The record and hash reported there for RFC 8785 implementations in
    # Python (rfc8785) and TypeScript. `at` is the integer 12; 12.0 is rejected.
    record = {
        "record_id": "fact-1",
        "observer": "town-requester",
        "subject": "seller-1",
        "claim": "delivered",
        "value": True,
        "at": 12,
    }
    assert chain_hash(record) == (
        "sha256:af8e17961bf5b549d49e900a96057bc7a52e720b859094f0f3671041a0749094"
    )
    with pytest.raises(RecordParseError):
        canonical_bytes({**record, "at": 12.0})


NFC_TEXT = "caf\u00e9"
NFD_TEXT = "cafe\u0301"


def test_nfc_text_is_accepted_and_non_nfc_text_is_rejected():
    assert (
        parse_record(json.dumps({"display_name": NFC_TEXT}))["display_name"] == NFC_TEXT
    )
    assert canonical_bytes({"display_name": NFC_TEXT}).hex().endswith("636166c3a9227d")
    for text in (json.dumps({"a": NFD_TEXT}), json.dumps({"a": [{"b": NFD_TEXT}]})):
        with pytest.raises(RecordParseError, match="NFC"):
            parse_record(text)
    with pytest.raises(RecordParseError, match="NFC"):
        sign_record({"display_name": NFD_TEXT}, Ed25519PrivateKey.generate())


@pytest.mark.parametrize(
    "path",
    [
        ("subject", "id"),
        ("subject", "deployment_id"),
        ("observer", "id"),
        ("observer", "admission_ref"),
        ("interaction", "ref"),
    ],
    ids=".".join,
)
def test_identifier_fields_must_be_printable_ascii(validator, path):
    record = parse_record((EXAMPLES_DIR / "outcome-report-supplier.json").read_bytes())
    validator.validate(record)
    record[path[0]] = {**record[path[0]], path[1]: "caf\u00e9"}
    errors = list(validator.iter_errors(record))
    assert len(errors) == 1
    assert list(errors[0].absolute_path) == list(path)
