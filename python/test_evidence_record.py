"""Tests for the evidence record schema and canonicalization/signing helpers."""

import json
from pathlib import Path

import jsonschema
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from evidence_record import canonical_bytes, chain_hash, sign_record, verify_record

ROOT = Path(__file__).parent.parent
SCHEMA_PATH = ROOT / "schema" / "evidence-record-v0.1.json"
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
    record = json.loads(path.read_text())
    validator.validate(record)


@pytest.mark.parametrize("path", INVALID_EXAMPLE_PATHS, ids=lambda p: p.name)
def test_invalid_examples_fail(validator, path):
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
