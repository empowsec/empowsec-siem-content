"""Generate the synthetic sample events in samples/ (Python standard library only).

Every sample is invented: organization 1001, users 52001-52010, addresses at example.com and
example.net. The script builds one envelope per event type (docs/event-schema.md, section 3) and
writes it in the body format of each connector type (section 7):

    samples/webhook/<event type>.json        exactly what the webhook connector posts
    samples/splunk_hec/<event type>.json     what the splunk_hec connector posts
    samples/sentinel/<event type>.json       what the sentinel_log_analytics connector posts
    samples/elastic_ecs/<event type>.json    what the elastic_ecs connector posts
    samples/webhook-strict_redact/*.json     a few events as they look under strict_redact

Usage:
    python tools/generate_samples.py            write the files
    python tools/generate_samples.py --check    exit 1 when the files on disk differ
"""

from __future__ import annotations

import copy
import hashlib
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLES = REPO_ROOT / "samples"
COMPANY_ID = 1001
SCHEMA_VERSION = "2026-05-19"
CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

PROFILES = {
    "webhook": "empowsec_json",
    "splunk_hec": "splunk_hec",
    "sentinel": "sentinel",
    "elastic_ecs": "elastic_ecs",
}

USERS = {
    52001: "jane.example@example.com",
    52002: "john.example@example.com",
    52003: "alex.example@example.com",
    52010: "sam.reviewer@example.com",
}


def sha256(value: str | None) -> str | None:
    if value is None or str(value).strip() == "":
        return None
    return hashlib.sha256(str(value).strip().encode()).hexdigest()


def email_hash(address: str | None) -> str | None:
    return None if address is None else sha256(address.strip().lower())


def iso(moment: datetime | None) -> str | None:
    return None if moment is None else moment.strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def at(day: int, hour: int, minute: int, second: int = 0) -> datetime:
    return datetime(2026, 12, day, hour, minute, second, tzinfo=timezone.utc)


def fake_ulid(number: int) -> str:
    tail, value = "", number
    for _ in range(16):
        tail = CROCKFORD[value % 32] + tail
        value //= 32
    return "01KCSAMPLE" + tail


def compact(value) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True)


def phishing_attempt_payload(attempt_id: int, user_id: int, status: str, **stamps: datetime | None) -> dict:
    return {
        "attempt_id": attempt_id,
        "campaign_id": 3101,
        "user_id": user_id,
        "status": status,
        "is_opened": stamps.get("opened_at") is not None,
        "is_clicked": stamps.get("clicked_at") is not None,
        "is_reported": stamps.get("reported_at") is not None,
        "is_replied": stamps.get("replied_at") is not None,
        "sent_at": iso(stamps.get("sent_at")),
        "opened_at": iso(stamps.get("opened_at")),
        "clicked_at": iso(stamps.get("clicked_at")),
        "reported_at": iso(stamps.get("reported_at")),
        "replied_at": iso(stamps.get("replied_at")),
        "message_id_hash": sha256(f"<sim-{attempt_id}@mail.example.net>"),
    }


def assignment_payload(status: str, **extra) -> dict:
    payload = {
        "assignment_id": 7301,
        "course_id": 210,
        "user_id": 52002,
        "status": status,
        "trigger_type": "manual",
        "due_at": iso(at(14, 23, 59, 59)),
        "completed_at": None,
        "valid_until": None,
        "is_exempt": False,
        "escalated_at": None,
    }
    payload.update(extra)
    return payload


def mail_payload(verdict: str, delivery_status: str | None, threat: str | None, score: float | None, rules: list[str]) -> dict:
    return {
        "gateway_event_id": "gw-evt-0000000000000001",
        "mail_message_id": 880101,
        "mail_message_recipient_id": 990201,
        "gateway_message_id_hash": sha256("4XAMPLEQ1D"),
        "rfc_message_id_hash": sha256("<invoice-4471@sender.example.net>"),
        "sender_domain": "sender.example.net",
        "subject_hash": sha256("Your invoice is ready"),
        "recipient_email_hash": email_hash(USERS[52001]),
        "recipient_domain": "example.com",
        "verdict": verdict,
        "delivery_status": delivery_status,
        "threat_category": threat,
        "spam_score": score,
        "rule_hits": rules,
        "policy_rule_id": None,
        "policy_rule_action": None,
        "policy_rule_symbol": None,
        "message_size_bytes": 48213,
        "received_at": iso(at(16, 8, 41, 5)),
        "scan_finished_at": iso(at(16, 8, 41, 9)),
    }


def events() -> list[dict]:
    """The sample events, one per event type, before they are put into an envelope."""
    sent = at(15, 9, 0, 12)
    mail_resource = {
        "mail_message_id": 880101,
        "mail_message_recipient_id": 990201,
        "recipient_domain": "example.com",
    }
    verdict = mail_payload("quarantined", "quarantined", "virus", 6.4, ["EXAMPLE_ATTACHMENT_MALWARE", "EXAMPLE_SPF_FAIL"])
    quarantine = dict(verdict)
    quarantine.update({
        "quarantine_item_id": 660301,
        "quarantine_type": "virus",
        "quarantine_status": "held",
        "content_sha256": sha256("example quarantined message file"),
        "content_size_bytes": 48213,
        "held_at": iso(at(16, 8, 41, 9)),
    })
    detonation = mail_payload("blocked", "rejected", "virus", 9.1, ["EXAMPLE_SANDBOX_MALICIOUS"])
    system_mail = ("system", "mail_gateway")
    return [
        dict(type="phishing.campaign_launched", capability="phishing", source="phishing", severity="info",
             occurred=sent - timedelta(seconds=12), actor=("system", "phishing_campaign"),
             resource=("phishing_campaign", "3101", None, []),
             payload={"campaign_id": 3101, "template_id": 412, "status": "sending",
                      "scheduled_at": iso(sent - timedelta(seconds=12)), "completed_at": None,
                      "sent_count": 0, "open_count": 0, "click_count": 0, "report_count": 0}),
        dict(type="phishing.delivery", capability="phishing", source="phishing", severity="info",
             occurred=sent, actor=("user", "52001"), resource=("phishing_attempt", "450001", None, []),
             payload=phishing_attempt_payload(450001, 52001, "sent", sent_at=sent)),
        dict(type="phishing.opened", capability="phishing", source="phishing", severity="info",
             occurred=at(15, 9, 14, 3), actor=("user", "52001"), resource=("phishing_attempt", "450001", None, []),
             payload=phishing_attempt_payload(450001, 52001, "opened", sent_at=sent, opened_at=at(15, 9, 14, 3))),
        dict(type="phishing.clicked", capability="phishing", source="phishing", severity="warning",
             occurred=at(15, 9, 15, 40), actor=("user", "52001"), resource=("phishing_attempt", "450001", None, []),
             payload=phishing_attempt_payload(450001, 52001, "clicked", sent_at=sent, opened_at=at(15, 9, 14, 3),
                                              clicked_at=at(15, 9, 15, 40))),
        dict(type="phishing.replied", capability="phishing", source="phishing", severity="warning",
             occurred=at(15, 10, 2, 11), actor=("user", "52003"), resource=("phishing_attempt", "450003", None, []),
             payload=phishing_attempt_payload(450003, 52003, "replied", sent_at=sent, opened_at=at(15, 9, 58, 30),
                                              replied_at=at(15, 10, 2, 11))),
        dict(type="phishing.reported", capability="phishing", source="phishing", severity="info",
             occurred=at(15, 9, 3, 55), actor=("user", "52002"), resource=("phishing_attempt", "450002", None, []),
             payload=phishing_attempt_payload(450002, 52002, "reported", sent_at=sent, opened_at=at(15, 9, 3, 20),
                                              reported_at=at(15, 9, 3, 55))),
        dict(type="reported_email.reviewed", capability="phishing", source="reported_email", severity="warning",
             occurred=at(16, 11, 20, 0), actor=("user", "52010"), resource=("reported_email", "21001", None, []),
             payload={"reported_email_id": 21001, "user_id": 52002, "classification": "phishing",
                      "status": "confirmed_threat", "reporter_email_hash": email_hash(USERS[52002]),
                      "sender_email_hash": email_hash("billing@sender.example.net"),
                      "subject_hash": sha256("Your invoice is ready"), "reviewed_by": 52010,
                      "reviewed_at": iso(at(16, 11, 20, 0))}),
        dict(type="training.assignment_assigned", capability="training", source="training", severity="info",
             occurred=at(1, 8, 0, 0), actor=("user", "52002"), resource=("assignment", "7301", None, []),
             payload=assignment_payload("assigned")),
        dict(type="training.assignment_completed", capability="training", source="training", severity="info",
             occurred=at(10, 15, 30, 0), actor=("user", "52002"), resource=("assignment", "7301", None, []),
             payload=assignment_payload("completed", completed_at=iso(at(10, 15, 30, 0)),
                                        valid_until=iso(at(10, 15, 30, 0) + timedelta(days=365)))),
        dict(type="training.assignment_overdue", capability="training", source="training", severity="warning",
             occurred=at(15, 0, 5, 0), actor=("user", "52003"), resource=("assignment", "7302", None, []),
             payload=dict(assignment_payload("overdue"), assignment_id=7302, user_id=52003)),
        dict(type="training.assignment_exempted", capability="training", source="training", severity="info",
             occurred=at(12, 9, 0, 0), actor=("user", "52001"), resource=("assignment", "7303", None, []),
             payload=dict(assignment_payload("assigned"), assignment_id=7303, user_id=52001, is_exempt=True)),
        dict(type="training.assignment_escalated", capability="training", source="training", severity="warning",
             occurred=at(17, 0, 5, 0), actor=("user", "52003"), resource=("assignment", "7302", None, []),
             payload=dict(assignment_payload("escalated"), assignment_id=7302, user_id=52003,
                          escalated_at=iso(at(17, 0, 5, 0)))),
        dict(type="risk.event_created", capability="risk", source="risk", severity="warning",
             occurred=at(15, 9, 15, 40), actor=("user", "52001"), resource=("risk_event", "93001", None, []),
             payload={"risk_event_id": 93001, "user_id": 52001, "event_type": "clicked_phishing",
                      "category": "negative", "base_points": 7, "half_life_days": 45,
                      "source_type": "phishing_attempt", "source_id": 450001}),
        dict(type="mail.message_verdict", capability="mail_security", source="mail_gateway", severity="critical",
             occurred=at(16, 8, 41, 9), actor=system_mail,
             resource=("mail_message_recipient", "990201", sha256("rcpt-0001"), mail_resource),
             payload=verdict),
        dict(type="mail.quarantine_held", capability="mail_security", source="mail_gateway", severity="critical",
             occurred=at(16, 8, 41, 9), actor=system_mail,
             resource=("mail_quarantine_item", "660301", sha256("q-0001"),
                       {"mail_message_recipient_id": 990201, "mail_quarantine_item_id": 660301,
                        "recipient_domain": "example.com"}),
             payload=quarantine),
        dict(type="mail.threat_detection", capability="mail_security", source="mail_gateway", severity="critical",
             occurred=at(16, 8, 43, 30), actor=system_mail,
             resource=("mail_message_recipient", "990201", sha256("rcpt-0001"), mail_resource),
             payload=detonation),
        dict(type="mail.gateway_rewrite_failure", capability="mail_security", source="mail_gateway", severity="warning",
             occurred=at(16, 13, 2, 0), actor=system_mail,
             resource=("mail_gateway_domain_config", "41", sha256("example.com"), {"recipient_domain": "example.com"}),
             payload={"gateway_event_id": "gw-evt-0000000000000002", "recipient_email_hash": email_hash(USERS[52003]),
                      "recipient_domain": "example.com", "failure_code": "example_rewrite_timeout",
                      "failure_reason": "Example: link rewriting timed out", "stage": "rewrite", "fail_open": True}),
        dict(type="governance.siem_connector_changed", capability="governance", source="governance", severity="warning",
             occurred=at(17, 16, 20, 0), actor=("user", "52010"), actor_email=USERS[52010],
             resource=("governance_siem_connector", "12", None, []),
             payload={"action": "deleted", "connector_id": 12, "connector_type": "splunk_hec",
                      "connector_name": "Example Splunk", "changed_fields": []}),
        dict(type="governance.evidence_export_downloaded", capability="governance", source="governance", severity="info",
             occurred=at(17, 16, 22, 0), actor=("api_key", "4"),
             resource=("governance_evidence_export", "310", None, []),
             payload={"export_id": 310, "export_type": "auditor_bundle", "channel": "api",
                      "checksum_sha256": "5f1c2e9a7b3d4c6e8f0a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d3e4f5a6",
                      "event_count": 1284, "api_credential_name": "Example GRC integration"}),
        dict(type="governance.privacy_profile_changed", capability="governance", source="governance", severity="warning",
             occurred=at(17, 16, 25, 0), actor=("user", "52010"), actor_email=USERS[52010],
             resource=("company_governance_setting", None, None, []),
             payload={"old_privacy_profile": "strict_redact", "new_privacy_profile": "hash_redact"}),
        dict(type="governance.siem_test", capability="governance", source="governance", severity="info",
             occurred=at(17, 16, 30, 0), actor=("user", "52010"), ingest_delay=0,
             resource=("governance_siem_connector", "13", None, []),
             payload={"test": True, "connector_type": "splunk_hec",
                      "message": "Test event sent from the EmpowSec SIEM connector settings. It is not evidence and can be ignored."}),
    ]


def _is_identifier_key(key: str) -> bool:
    return key == "id" or key.endswith("_id") or key.endswith("_by") or key in ("source_id", "resource_id", "actor_id")


def _strict_scalar(key: str, item):
    if (isinstance(item, (str, int, float)) and not isinstance(item, bool) and item != ""
            and "hash" not in key and (_is_identifier_key(key) or "domain" in key)):
        return sha256(str(item))
    return item


def strict(value, parent: str = ""):
    """Apply the strict_redact renames described in docs/event-schema.md, section 6."""
    if isinstance(value, list):
        return [strict(item, parent) if isinstance(item, (dict, list)) else _strict_scalar(parent, item) for item in value]
    result = {}
    for key, item in value.items():
        lowered = key.lower()
        hashable = (isinstance(item, (str, int, float)) and not isinstance(item, bool) and item != ""
                    and "hash" not in lowered and (_is_identifier_key(lowered) or "domain" in lowered))
        if hashable:
            result[key if key.endswith("_hash") else key + "_hash"] = sha256(str(item))
        elif isinstance(item, (dict, list)):
            result[key] = strict(item, lowered)
        else:
            result[key] = item
    return result


def envelope(sample: dict, number: int, profile: str, redaction: str = "hash_redact") -> dict:
    actor_type, actor_id = sample["actor"]
    resource_type, resource_id, key_hash, attributes = sample["resource"]
    payload = copy.deepcopy(sample["payload"])
    attributes = copy.deepcopy(attributes)
    if redaction == "strict_redact":
        payload = strict(payload)
        attributes = strict(attributes) if attributes else attributes
        actor_id = None
        resource_id = None
    occurred = sample["occurred"]
    return {
        "schema": {"name": "empowsec.governance.evidence", "version": SCHEMA_VERSION, "profile": profile},
        "tenant": {"company_id": COMPANY_ID},
        "event": {
            "id": fake_ulid(number),
            "type": sample["type"],
            "capability": sample["capability"],
            "source": sample["source"],
            "severity": sample["severity"],
            "occurred_at": iso(occurred),
            "ingested_at": iso(occurred + timedelta(seconds=sample.get("ingest_delay", 2))),
            "idempotency_key": hashlib.sha256(f"sample:{number}".encode()).hexdigest(),
        },
        "actor": {"type": actor_type, "id": actor_id, "email_hash": email_hash(sample.get("actor_email"))},
        "resource": {"type": resource_type, "id": resource_id, "key_hash": key_hash, "attributes": attributes},
        "evidence": {"payload_hash": hashlib.sha256(compact(payload).encode()).hexdigest(), "payload": payload},
        "privacy": {
            "redaction_profile": redaction,
            "raw_field_families": [],
            "full_message_exported": False,
            "attachment_contents_exported": False,
        },
    }


def wrap(connector: str, sample: dict, number: int) -> dict:
    body = envelope(sample, number, PROFILES[connector])
    occurred = sample["occurred"]
    if connector == "webhook":
        return body
    if connector == "splunk_hec":
        return {"time": int(occurred.timestamp()), "host": "empowsec", "source": "empowsec:governance",
                "sourcetype": "_json", "event": body}
    if connector == "sentinel":
        body.update({"TimeGenerated": iso(occurred), "EventType": sample["type"], "CompanyId": COMPANY_ID})
        return body
    if connector == "elastic_ecs":
        return {
            "@timestamp": iso(occurred),
            "event": {"id": body["event"]["id"], "kind": "event", "category": ["configuration"], "type": ["info"],
                      "dataset": "empowsec.governance", "severity": sample["severity"]},
            "organization": {"id": str(COMPANY_ID)},
            "empowsec": body,
        }
    raise ValueError(connector)


def render() -> dict[Path, str]:
    files: dict[Path, str] = {}
    for number, sample in enumerate(events(), start=1):
        for connector in PROFILES:
            files[SAMPLES / connector / f"{sample['type']}.json"] = json.dumps(wrap(connector, sample, number), indent=2) + "\n"
        if sample["type"] in ("phishing.clicked", "reported_email.reviewed", "mail.message_verdict", "training.assignment_overdue",
                              "governance.siem_connector_changed", "governance.evidence_export_downloaded"):
            body = envelope(sample, number, PROFILES["webhook"], "strict_redact")
            files[SAMPLES / "webhook-strict_redact" / f"{sample['type']}.json"] = json.dumps(body, indent=2) + "\n"
    return files


def main(argv: list[str]) -> int:
    files = render()
    if "--check" in argv:
        stale = [path for path, text in files.items() if not path.exists() or path.read_text(encoding="utf-8") != text]
        extra = [path for path in SAMPLES.rglob("*.json") if path not in files]
        for path in stale:
            print(f"out of date: {path.relative_to(REPO_ROOT)}")
        for path in extra:
            print(f"not generated by this script: {path.relative_to(REPO_ROOT)}")
        return 1 if stale or extra else 0
    for path, text in files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {len(files)} sample files")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
