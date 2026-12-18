"""Send the synthetic sample events to your SIEM endpoint to test a deployment (standard library only).

The events go out one per HTTPS POST, the way the EmpowSec connector sends them. Timestamps are
moved so that the newest sample is "now" (use --keep-time to send them unchanged).

    python tools/send_samples.py splunk_hec
    python tools/send_samples.py sentinel
    python tools/send_samples.py elastic_ecs
    python tools/send_samples.py webhook

Environment variables (never put secrets on the command line or in files):
    EMPOWSEC_TEST_URL            endpoint URL (HEC event endpoint, Logic App URL, Elasticsearch _doc URL, ...)
    EMPOWSEC_TEST_AUTHORIZATION  optional Authorization header value, e.g. "Splunk <token>" or "ApiKey <key>"
    EMPOWSEC_TEST_SIGNING_SECRET optional; adds X-EmpowSec-Signature like a connector with a signing secret
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
ISO = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$")
FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"


def parse(value: str) -> datetime:
    return datetime.strptime(value, FORMAT).replace(tzinfo=timezone.utc)


def timestamps(node) -> list[datetime]:
    if isinstance(node, dict):
        return [t for value in node.values() for t in timestamps(value)]
    if isinstance(node, list):
        return [t for value in node for t in timestamps(value)]
    return [parse(node)] if isinstance(node, str) and ISO.match(node) else []


def shift(node, delta):
    if isinstance(node, dict):
        return {key: (int(value + delta.total_seconds()) if key == "time" and isinstance(value, int) else shift(value, delta))
                for key, value in node.items()}
    if isinstance(node, list):
        return [shift(value, delta) for value in node]
    if isinstance(node, str) and ISO.match(node):
        return (parse(node) + delta).strftime(FORMAT)
    return node


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("format", choices=["webhook", "splunk_hec", "sentinel", "elastic_ecs"])
    parser.add_argument("--keep-time", action="store_true", help="send the original sample timestamps")
    parser.add_argument("--only", help="send only this event type, e.g. phishing.clicked")
    args = parser.parse_args()

    url = os.environ.get("EMPOWSEC_TEST_URL", "")
    if not url.startswith("https://"):
        print("Set EMPOWSEC_TEST_URL to the https:// endpoint to test.", file=sys.stderr)
        return 2
    authorization = os.environ.get("EMPOWSEC_TEST_AUTHORIZATION")
    secret = os.environ.get("EMPOWSEC_TEST_SIGNING_SECRET")

    files = sorted((SAMPLES / args.format).glob("*.json"))
    if args.only:
        files = [f for f in files if f.stem == args.only]
    events = [json.loads(f.read_text(encoding="utf-8")) for f in files]
    if not args.keep_time and events:
        newest = max(t for event in events for t in timestamps(event))
        delta = datetime.now(timezone.utc) - newest
        events = [shift(event, delta) for event in events]

    failures = 0
    for path, event in zip(files, events):
        body = json.dumps(event, separators=(",", ":")).encode()
        headers = {"Content-Type": "application/json", "X-EmpowSec-Governance-Event": path.stem}
        if path.stem == "governance.siem_test":
            headers.update({"X-EmpowSec-Governance-Test": "true", "X-EmpowSec-Governance-Delivery": "0"})
        if authorization:
            headers["Authorization"] = authorization
        if secret:
            headers["X-EmpowSec-Signature"] = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
        request = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                print(f"{response.status}  {path.stem}")
        except urllib.error.HTTPError as exc:
            failures += 1
            print(f"{exc.code}  {path.stem}  {exc.read()[:300].decode(errors='replace')}")
        except urllib.error.URLError as exc:
            failures += 1
            print(f"ERR  {path.stem}  {exc.reason}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
