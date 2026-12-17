"""Regenerate vectors/binding/ from fixed seeds.

Run from the repository root:

    python scripts/gen_binding_vectors.py

Every key is derived from a fixed name, so the output is the same on every run.
Each case is one attack (or the honest baseline) from SPEC.md, "Binding an
outcome report".
"""

import copy
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "python"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from evidence_record import (
    chain_hash,
    did_key_from_public_key,
    sign_record,
)

OUT = ROOT / "vectors" / "binding"
KEY_NAMES = ["proxy", "caller", "stranger", "fake-proxy", "subject"]


def seed(name: str) -> bytes:
    return hashlib.sha256(f"agent-evidence-schema/binding/{name}".encode()).digest()


KEYS = {name: Ed25519PrivateKey.from_private_bytes(seed(name)) for name in KEY_NAMES}
DID = {name: did_key_from_public_key(key.public_key()) for name, key in KEYS.items()}

SUBJECT = {
    "kind": "supplier",
    "id": DID["subject"],
    "card_hash": "sha256:" + "5e" * 32,
    "deployment_id": "kajota-labs/payments/eu-west-1",
}
REF = "urn:uuid:01890a5d-ac96-774b-bcce-b302099a8057"


def observer(name: str) -> dict:
    return {"id": DID[name], "key_id": DID[name]}


def unsigned_witness() -> dict:
    return {
        "schema_version": "0.2.0",
        "record_id": "01JB0000000000000000000W01",
        "type": "interaction_witness",
        "subject": copy.deepcopy(SUBJECT),
        "observer": observer("proxy"),
        "claim": {"capability": "payment.transfer"},
        "interaction": {"ref": REF, "caller": DID["caller"]},
        "observation": {
            "observed_at": "2026-12-01T10:00:00Z",
            "method": "proxy_witness",
            "result": "fulfilled",
            "measurements": {"latency_ms": 412},
        },
    }


def unsigned_report(witness: dict, signer: str = "caller") -> dict:
    return {
        "schema_version": "0.2.0",
        "record_id": "01JB0000000000000000000R01",
        "type": "outcome_report",
        "subject": copy.deepcopy(SUBJECT),
        "observer": observer(signer),
        "claim": {"capability": "payment.transfer"},
        "interaction": {"ref": REF, "witness": chain_hash(witness)},
        "observation": {
            "observed_at": "2026-12-01T10:05:00Z",
            "method": "transaction_outcome",
            "result": "fulfilled",
        },
    }


def sign(record: dict, name: str) -> dict:
    return sign_record(record, KEYS[name])


def pair(
    edit_witness=None, edit_report=None, report_signer="caller", witness_signer="proxy"
):
    witness = unsigned_witness()
    if edit_witness:
        edit_witness(witness)
    witness = sign(witness, witness_signer)
    report = unsigned_report(witness, report_signer)
    if edit_report:
        edit_report(report)
    return witness, sign(report, report_signer)


def check_case(description, witness, report, bound, code=None, trusted=("proxy",)):
    expect = {"bound": bound}
    if code:
        expect["includes"] = code
    return {
        "kind": "check",
        "description": description,
        "trusted_proxies": [DID[name] for name in trusted],
        "witness": witness,
        "report": report,
        "expect": expect,
    }


def set_path(path, value):
    def edit(record):
        node = record
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = value

    return edit


def cases():
    w, r = pair()
    yield (
        "01-honest-pair",
        check_case(
            "The caller rates a finished call that the trusted proxy witnessed.",
            w,
            r,
            True,
        ),
    )

    w, r = pair(report_signer="stranger")
    yield (
        "02-stranger-rates-real-witness",
        check_case(
            "A party that did not make the call signs a rating and names the real witness.",
            w,
            r,
            False,
            "caller_mismatch",
        ),
    )

    w, _ = pair()

    def spoof(report):
        report["observer"]["id"] = DID["caller"]

    r = unsigned_report(w, "stranger")
    spoof(r)
    r = sign(r, "stranger")
    yield (
        "03-stranger-copies-caller-id",
        check_case(
            "The stranger also writes the caller's did:key into its free-text observer.id.",
            w,
            r,
            False,
            "caller_mismatch",
        ),
    )

    def fake_observer(witness):
        witness["observer"] = observer("fake-proxy")

    w, r = pair(edit_witness=fake_observer, witness_signer="fake-proxy")
    yield (
        "04-self-made-proxy",
        check_case(
            "An attacker makes its own proxy key and witnesses a call that never happened.",
            w,
            r,
            False,
            "witness_untrusted",
        ),
    )

    w, r = pair(edit_witness=set_path(["observation", "method"], "peer_report"))
    yield (
        "05-witness-wrong-method",
        check_case(
            "The trusted proxy key signs a witness whose method is not proxy_witness.",
            w,
            r,
            False,
            "witness_method",
        ),
    )

    def drop_caller(witness):
        del witness["interaction"]["caller"]

    w, r = pair(edit_witness=drop_caller)
    yield (
        "06-witness-without-caller",
        check_case(
            "The witness names no caller, so no rating can be bound to it.",
            w,
            r,
            False,
            "caller_missing",
        ),
    )

    w, r = pair(edit_report=set_path(["claim", "capability"], "storage.read"))
    yield (
        "07-other-capability",
        check_case(
            "A real witness for payment.transfer backs a rating for storage.read.",
            w,
            r,
            False,
            "capability_mismatch",
        ),
    )

    w, r = pair(edit_witness=set_path(["observation", "result"], "failed"))
    yield (
        "08-fulfilled-after-failed-call",
        check_case(
            "The rating says fulfilled, but the proxy saw the call fail.",
            w,
            r,
            False,
            "result_contradicts_witness",
        ),
    )

    def failed_both(record):
        record["observation"]["result"] = "failed"

    w, r = pair(edit_witness=failed_both, edit_report=failed_both)
    yield (
        "09-failed-call-rated-failed",
        check_case(
            "The proxy saw the call fail and the caller rates it failed. This is bound.",
            w,
            r,
            True,
        ),
    )

    w, r = pair(edit_witness=set_path(["observation", "result"], "unreachable"))
    yield (
        "10-call-never-finished",
        check_case(
            "The proxy saw no final state, so there is no finished call to rate.",
            w,
            r,
            False,
            "interaction_incomplete",
        ),
    )

    w, r = pair(
        edit_report=set_path(["observation", "observed_at"], "2026-12-01T09:59:59.999Z")
    )
    yield (
        "11-rating-before-call",
        check_case(
            "The rating is dated before the witnessed call.",
            w,
            r,
            False,
            "report_before_witness",
        ),
    )

    w, r = pair(
        edit_report=set_path(
            ["subject", "deployment_id"], "kajota-labs/payments/us-east-1"
        )
    )
    yield (
        "12-other-deployment",
        check_case(
            "The rating names another deployment of the subject than the witness.",
            w,
            r,
            False,
            "subject_mismatch",
        ),
    )

    w, r = pair()
    w_changed = copy.deepcopy(w)
    w_changed["observation"]["measurements"]["latency_ms"] = 5
    yield (
        "13-witness-changed-after-signing",
        check_case(
            "The witness is changed after the proxy signed it.",
            w_changed,
            r,
            False,
            "witness_invalid",
        ),
    )

    def proxy_as_caller(witness):
        witness["interaction"]["caller"] = DID["proxy"]

    w, r = pair(edit_witness=proxy_as_caller, report_signer="proxy")
    yield (
        "14-proxy-rates-its-own-witness",
        check_case(
            "The trusted proxy names itself as caller and rates the call.",
            w,
            r,
            False,
            "reporter_is_witness",
        ),
    )

    w, r = pair()
    yield (
        "15-no-trusted-proxies",
        check_case(
            "The consumer trusts no proxy. Nothing is bound.",
            w,
            r,
            False,
            "witness_untrusted",
            trusted=(),
        ),
    )

    def subject_calls(witness):
        witness["interaction"]["caller"] = DID["subject"]

    w, r = pair(edit_witness=subject_calls, report_signer="subject")
    yield (
        "16-subject-rates-itself",
        check_case(
            "The subject calls itself through the proxy and rates the call.",
            w,
            r,
            False,
            "report_invalid",
        ),
    )

    w, _ = pair()
    w_other = unsigned_witness()
    w_other["record_id"] = "01JB0000000000000000000W02"
    w_other = sign(w_other, "proxy")
    r = sign(unsigned_report(w_other), "caller")
    yield (
        "17-rating-names-another-witness",
        check_case(
            "The rating names a different witness record than the one it is checked against.",
            w,
            r,
            False,
            "witness_hash_mismatch",
        ),
    )

    w, r = pair(
        edit_report=set_path(
            ["interaction", "ref"], "urn:uuid:01890a5d-ac96-774b-bcce-b302099a8059"
        )
    )
    yield (
        "18-rating-names-another-interaction",
        check_case(
            "The rating names the right witness hash but a different interaction.",
            w,
            r,
            False,
            "interaction_mismatch",
        ),
    )

    w, r1 = pair()
    r2 = unsigned_report(w)
    r2["record_id"] = "01JB0000000000000000000R02"
    r2["observation"]["result"] = "failed"
    r2 = sign(r2, "caller")
    w_other = unsigned_witness()
    w_other["record_id"] = "01JB0000000000000000000W02"
    w_other["interaction"]["ref"] = "urn:uuid:01890a5d-ac96-774b-bcce-b302099a8058"
    w_other = sign(w_other, "proxy")
    r3 = unsigned_report(w_other)
    r3["record_id"] = "01JB0000000000000000000R03"
    r3["interaction"]["ref"] = w_other["interaction"]["ref"]
    r3 = sign(r3, "caller")
    yield (
        "19-one-rating-per-witness",
        {
            "kind": "select",
            "description": (
                "The caller signs two different ratings for one witness, and one rating for a "
                "second witness. The first two cancel out; only the third is bound. The same "
                "rating sent twice counts once."
            ),
            "trusted_proxies": [DID["proxy"]],
            "witnesses": [w, w_other],
            "reports": [r1, r2, r3, copy.deepcopy(r3)],
            "expect": {"bound_record_ids": [r3["record_id"]]},
        },
    )


def respell_signature(record: dict) -> dict:
    """Return a copy whose base64 signature has its spare bits set.

    A lenient base64 decoder reads the same 64 bytes from it, but its chain
    hash differs from the original's.
    """
    copy_ = copy.deepcopy(record)
    encoded = copy_["signature"].removeprefix("base64:")
    last = encoded[-3]
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    respelled = alphabet[alphabet.index(last) | 0b11]
    copy_["signature"] = "base64:" + encoded[:-3] + respelled + "=="
    return copy_


def extra_cases():
    w, r = pair(edit_report=set_path(["type"], "liveness"))
    yield (
        "21-rating-of-wrong-type",
        check_case(
            "A liveness record is offered as a rating.", w, r, False, "report_type"
        ),
    )

    w, r = pair(edit_report=set_path(["subject", "id"], DID["stranger"]))
    yield (
        "22-other-subject",
        check_case(
            "The rating names another subject than the witness.",
            w,
            r,
            False,
            "subject_mismatch",
        ),
    )

    def no_deployment(witness):
        del witness["subject"]["deployment_id"]

    w = unsigned_witness()
    no_deployment(w)
    w = sign(w, "proxy")
    r = sign(unsigned_report(w), "caller")
    yield (
        "23-rating-adds-unwitnessed-deployment",
        check_case(
            "The proxy did not record a deployment, but the rating claims one.",
            w,
            r,
            False,
            "subject_mismatch",
        ),
    )

    w, r = pair()
    yield (
        "24-witness-signature-respelled",
        check_case(
            "The witness signature is respelled, so its chain hash changes and it no longer verifies.",
            respell_signature(w),
            r,
            False,
            "witness_invalid",
        ),
    )

    w, r = pair(edit_report=set_path(["observation", "result"], "excellent"))
    yield (
        "25-rating-result-not-in-enum",
        check_case(
            "The rating's result is not one of the four schema values.",
            w,
            r,
            False,
            "report_result_unknown",
        ),
    )

    w, r = pair(edit_witness=set_path(["type"], "liveness"))
    yield (
        "28-witness-of-wrong-type",
        check_case(
            "The trusted proxy's liveness record is offered as a witness.",
            w,
            r,
            False,
            "witness_type",
        ),
    )

    def no_capability(record):
        del record["claim"]["capability"]

    w, r = pair(edit_witness=no_capability, edit_report=no_capability)
    yield (
        "27-no-capability-on-either-side",
        check_case(
            "Neither record names a capability. Absent on both sides is not a match.",
            w,
            r,
            False,
            "capability_mismatch",
        ),
    )

    w = unsigned_witness()
    no_deployment(w)
    w = sign(w, "proxy")
    r = unsigned_report(w)
    r["subject"]["deployment_id"] = None
    r = sign(r, "caller")
    yield (
        "29-rating-adds-null-deployment",
        check_case(
            "The proxy did not record a deployment; the rating has deployment_id null. "
            "Absent and null are different, so this is not a match.",
            w,
            r,
            False,
            "subject_mismatch",
        ),
    )

    def null_ref(record):
        record["interaction"]["ref"] = None

    w, r = pair(edit_witness=null_ref, edit_report=null_ref)
    yield (
        "30-null-ref-on-both-sides",
        check_case(
            "Both records have interaction.ref null. Null never matches.",
            w,
            r,
            False,
            "interaction_mismatch",
        ),
    )

    w, r = pair(
        edit_witness=set_path(["interaction", "ref"], 1),
        edit_report=set_path(["interaction", "ref"], True),
    )
    yield (
        "31-number-ref-and-boolean-ref",
        check_case(
            "The witness ref is the number 1 and the rating ref is true. Only equal "
            "strings match.",
            w,
            r,
            False,
            "interaction_mismatch",
        ),
    )

    w, r = pair(
        edit_witness=set_path(["observation", "observed_at"], "0000-01-01T00:00:00Z")
    )
    yield (
        "32-witness-in-year-zero",
        check_case(
            "The witness time is in year 0000, which is not a valid date.",
            w,
            r,
            False,
            "report_before_witness",
        ),
    )

    w, r = pair()
    r["observer"]["key_id"] = "did:key:z" + "2" * 20000
    yield (
        "33-oversized-did-key",
        check_case(
            "The rating's key_id is a 20009-character did:key. It is refused by length "
            "before any decoding, so it is cheap to reject.",
            w,
            r,
            False,
            "report_invalid",
        ),
    )

    w, honest = pair()
    naive = unsigned_report(w, "stranger")
    naive["record_id"] = "01JB0000000000000000000R09"
    naive["observation"]["observed_at"] = "2026-12-01T10:06:00"
    naive = sign(naive, "stranger")
    odd_subject = copy.deepcopy(honest)
    odd_subject["subject"]["id"] = ["not", "a", "string"]
    odd_key = copy.deepcopy(w)
    odd_key["observer"]["key_id"] = ["not", "a", "string"]
    yield (
        "26-malformed-records-do-not-break-selection",
        {
            "kind": "select",
            "description": (
                "Records from third parties with wrong shapes: a naive timestamp, a list as "
                "subject.id, a list as observer.key_id, a report that is not an object. None "
                "of them is bound, nothing raises, and the honest rating stays bound."
            ),
            "trusted_proxies": [DID["proxy"]],
            "witnesses": [w, odd_key, "not an object"],
            "reports": [naive, odd_subject, honest, 7],
            "expect": {"bound_record_ids": [honest["record_id"]]},
        },
    )

    w, r = pair()
    yield (
        "20-respelled-signature-does-not-cancel",
        {
            "kind": "select",
            "description": (
                "A third party sends the caller's rating again with the base64 signature "
                "spelled differently (same bytes, spare bits set). The copy does not verify, "
                "so it cannot cancel the honest rating."
            ),
            "trusted_proxies": [DID["proxy"]],
            "witnesses": [w],
            "reports": [r, respell_signature(r)],
            "expect": {"bound_record_ids": [r["record_id"]]},
        },
    )


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    keys = {
        "derivation": "seed = sha256('agent-evidence-schema/binding/' + name)",
        "keys": [
            {
                "name": name,
                "seed_hex": seed(name).hex(),
                "did_key": DID[name],
            }
            for name in KEY_NAMES
        ],
    }
    (OUT / "keys.json").write_text(json.dumps(keys, indent=2) + "\n")
    for name, case in [*cases(), *extra_cases()]:
        (OUT / f"{name}.json").write_text(
            json.dumps(case, indent=2, ensure_ascii=False) + "\n"
        )


if __name__ == "__main__":
    main()
