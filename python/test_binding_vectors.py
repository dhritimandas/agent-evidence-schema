"""Conformance tests driven by the files in vectors/binding/.

Each file is one attack from SPEC.md, "Binding an outcome report", or the
honest baseline. Another implementation passes when it gives the same result
for every file.
"""

import json
from pathlib import Path

import jsonschema
import pytest

import evidence_record

ROOT = Path(__file__).parent.parent
BINDING_DIR = ROOT / "vectors" / "binding"
CASE_PATHS = sorted(p for p in BINDING_DIR.glob("*.json") if p.name != "keys.json")
VALIDATOR = jsonschema.Draft202012Validator(
    json.loads((ROOT / "schema" / "evidence-record-v0.2.json").read_text())
)


def _case(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_every_attack_in_the_spec_has_a_vector():
    assert len(CASE_PATHS) == 33


@pytest.mark.parametrize("path", CASE_PATHS, ids=lambda p: p.stem)
def test_binding_vector(path):
    case = _case(path)
    trusted = set(case["trusted_proxies"])
    if case["kind"] == "check":
        failures = evidence_record.check_outcome_report(
            case["report"], case["witness"], trusted_proxies=trusted
        )
        if case["expect"]["bound"]:
            assert failures == []
        else:
            assert case["expect"]["includes"] in failures
    else:
        bound = evidence_record.bound_reports(
            case["reports"], case["witnesses"], trusted_proxies=trusted
        )
        assert (
            sorted(r["record_id"] for r in bound) == case["expect"]["bound_record_ids"]
        )


@pytest.mark.parametrize("path", CASE_PATHS, ids=lambda p: p.stem)
def test_binding_vector_records_are_schema_valid_except_the_attack(path):
    # Records in the vectors are well-formed, so a failure comes from the
    # binding rule under test and not from a malformed record. The two
    # exceptions are the attacks that are themselves schema violations.
    case = _case(path)
    records = (
        [case["report"], case["witness"]]
        if case["kind"] == "check"
        else case["reports"] + case["witnesses"]
    )
    expected_schema_failure = path.stem in {
        "05-witness-wrong-method",
        "06-witness-without-caller",
        "25-rating-result-not-in-enum",
        "27-no-capability-on-either-side",
        "29-rating-adds-null-deployment",
        "30-null-ref-on-both-sides",
        "31-number-ref-and-boolean-ref",
        "33-oversized-did-key",
    }
    if path.stem == "26-malformed-records-do-not-break-selection":
        return
    errors = [e for record in records for e in VALIDATOR.iter_errors(record)]
    assert bool(errors) == expected_schema_failure


def test_an_empty_trusted_set_binds_nothing():
    case = _case(BINDING_DIR / "01-honest-pair.json")
    assert "witness_untrusted" in evidence_record.check_outcome_report(
        case["report"], case["witness"], trusted_proxies=set()
    )


def test_vectors_regenerate_identically(tmp_path, monkeypatch):
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "gen", ROOT / "scripts" / "gen_binding_vectors.py"
    )
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    monkeypatch.setattr(gen, "OUT", tmp_path)
    gen.main()
    for path in [*CASE_PATHS, BINDING_DIR / "keys.json"]:
        assert (tmp_path / path.name).read_text() == path.read_text(), path.name


def test_hostile_shapes_never_raise():
    # Replace one field at a time with every JSON shape. The check must return
    # failure codes, never raise, and never bind the changed record.
    case = _case(BINDING_DIR / "01-honest-pair.json")
    trusted = set(case["trusted_proxies"])
    shapes = [None, 0, 2**60, -1, "", "x", [], ["a"], {}, {"a": 1}, True]
    paths = [
        ("observer",),
        ("observer", "key_id"),
        ("observer", "id"),
        ("subject",),
        ("subject", "id"),
        ("subject", "card_hash"),
        ("claim",),
        ("claim", "capability"),
        ("interaction",),
        ("interaction", "ref"),
        ("interaction", "witness"),
        ("interaction", "caller"),
        ("observation",),
        ("observation", "observed_at"),
        ("observation", "result"),
        ("observation", "method"),
        ("signature",),
        ("type",),
    ]
    for which in ("report", "witness"):
        for path in paths:
            for shape in shapes:
                report = json.loads(json.dumps(case["report"]))
                witness = json.loads(json.dumps(case["witness"]))
                node = report if which == "report" else witness
                if (
                    path[0] == "interaction"
                    and len(path) == 2
                    and path[1] not in node.get("interaction", {})
                ):
                    continue
                for key in path[:-1]:
                    node = node[key]
                node[path[-1]] = shape
                failures = evidence_record.check_outcome_report(
                    report, witness, trusted_proxies=trusted
                )
                assert failures, (which, path, shape)
                bound = evidence_record.bound_reports(
                    [report, case["report"]],
                    [witness, case["witness"]],
                    trusted_proxies=trusted,
                )
                assert [r["record_id"] for r in bound] == [
                    case["report"]["record_id"]
                ] or (which == "report" and bound == [case["report"]]), (
                    which,
                    path,
                    shape,
                )


def test_parse_rejects_deep_nesting_without_recursion_error():
    for depth in (65, 100_000):
        text = '{"a":' + "[" * depth + "]" * depth + "}"
        with pytest.raises(evidence_record.RecordParseError):
            evidence_record.parse_record(text)


def test_long_did_key_is_refused_fast():
    import time

    start = time.perf_counter()
    with pytest.raises(ValueError):
        evidence_record.public_key_from_did_key("did:key:z" + "2" * 1_000_000)
    assert time.perf_counter() - start < 0.1
