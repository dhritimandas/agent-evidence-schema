"""Tests for the evidence record schema and canonicalization/signing helpers."""

import json
from pathlib import Path

import jsonschema
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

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
