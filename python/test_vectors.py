"""Conformance tests driven by the files in vectors/."""

import json
from pathlib import Path

import jsonschema
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from evidence_record import (
    RecordParseError,
    canonical_bytes,
    did_key_from_public_key,
    parse_record,
    sign_record,
    verify_record,
)

ROOT = Path(__file__).parent.parent
SCHEMA = json.loads((ROOT / "schema" / "evidence-record-v0.2.json").read_text())
VECTORS_DIR = ROOT / "vectors"
KEYS_FILE = json.loads((VECTORS_DIR / "keys.json").read_text())
KEYS = {k["name"]: k for k in KEYS_FILE["keys"]}
CASE_PATHS = sorted((VECTORS_DIR / "cases").glob("*.json"))
EXAMPLE_PATHS = sorted((ROOT / "examples").glob("*.json"))
VALIDATOR = jsonschema.Draft202012Validator(SCHEMA)
PARSE_ERROR_TEXT = {
    "float": "non-integer number",
    "duplicate_key": "duplicate key",
    "non_nfc": "not in Unicode NFC",
}
SCHEMA_ERROR_KEYWORD = {"non_ascii_key": "propertyNames", "non_ascii_identifier": "not"}
# Where in the record the rule must fail, for reasons that name one field.
SCHEMA_ERROR_PATH = {"non_ascii_identifier": ("subject", "id")}


def _private_key(name: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(KEYS[name]["seed_hex"]))


def _public_key_for_did(did_key: str) -> Ed25519PublicKey:
    (key,) = [k for k in KEYS.values() if k["did_key"] == did_key]
    return Ed25519PublicKey.from_public_bytes(bytes.fromhex(key["public_key_hex"]))


def _load_case(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.mark.parametrize("name", sorted(KEYS))
def test_vector_key_is_consistent(name):
    public_key = _private_key(name).public_key()

    raw = public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
    assert raw.hex() == KEYS[name]["public_key_hex"]
    assert did_key_from_public_key(public_key) == KEYS[name]["did_key"]


def test_vectors_cover_required_cases():
    names = {path.stem for path in CASE_PATHS}

    assert {
        "01-baseline",
        "02-whole-number-float",
        "03-exponent",
        "04-negative-zero",
        "05-non-bmp-key",
        "06-duplicate-key",
        "07-nfc-text",
        "08-nfd-text",
        "09-non-ascii-identifier",
    } <= names


@pytest.mark.parametrize(
    "path",
    [p for p in CASE_PATHS if _load_case(p)["expect"] == "accept"],
    ids=lambda p: p.stem,
)
def test_accept_vector(path):
    case = _load_case(path)

    record = parse_record(case["input"])
    signed = sign_record(record, _private_key(case["key"]))
    unsigned = {k: v for k, v in signed.items() if k != "signature"}

    VALIDATOR.validate(signed)
    assert canonical_bytes(unsigned).hex() == case["canonical_hex"]
    assert signed["signature"] == case["signature"]
    assert verify_record(signed, _public_key_for_did(record["observer"]["key_id"]))


@pytest.mark.parametrize(
    "path",
    [p for p in CASE_PATHS if _load_case(p)["expect"] == "reject"],
    ids=lambda p: p.stem,
)
def test_reject_vector(path):
    case = _load_case(path)

    if case["reject_at"] == "parse":
        with pytest.raises(RecordParseError, match=PARSE_ERROR_TEXT[case["reason"]]):
            parse_record(case["input"])
    else:
        # Sign first, so that a missing signature cannot be the reason it fails.
        signed = sign_record(parse_record(case["input"]), _private_key(case["key"]))
        errors = list(VALIDATOR.iter_errors(signed))
        keyword = SCHEMA_ERROR_KEYWORD[case["reason"]]
        assert errors
        assert all(keyword in error.schema_path for error in errors)
        path = SCHEMA_ERROR_PATH.get(case["reason"])
        if path:
            assert all(tuple(error.absolute_path) == path for error in errors)


@pytest.mark.parametrize("path", EXAMPLE_PATHS, ids=lambda p: p.name)
def test_example_signature_verifies(path):
    record = parse_record(path.read_text())

    public_key = _public_key_for_did(record["observer"]["key_id"])

    assert verify_record(record, public_key)
