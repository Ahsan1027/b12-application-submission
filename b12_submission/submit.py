#!/usr/bin/env python3
"""
B12 application submission script.

This script builds a canonical JSON payload, signs it with HMAC-SHA256,
submits it to the B12 endpoint, and prints the returned receipt token.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

SUBMISSION_URL = "https://b12.io/apply/submission"
DEFAULT_SIGNING_SECRET = "hello-there-from-b12"


def utc_timestamp_iso8601_millis() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def build_payload(name: str, email: str, resume_link: str, repository_link: str, action_run_link: str) -> dict[str, str]:
    return {
        "action_run_link": action_run_link,
        "email": email,
        "name": name,
        "repository_link": repository_link,
        "resume_link": resume_link,
        "timestamp": utc_timestamp_iso8601_millis(),
    }


def canonical_json_bytes(payload: dict[str, str]) -> bytes:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return canonical.encode("utf-8")


def signature_header_value(body_bytes: bytes, signing_secret: str) -> str:
    digest = hmac.new(signing_secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def submit(body_bytes: bytes, signature_value: str) -> str:
    request = Request(
        url=SUBMISSION_URL,
        data=body_bytes,
        method="POST",
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "X-Signature-256": signature_value,
        },
    )

    with urlopen(request, timeout=30) as response:
        response_body = response.read().decode("utf-8")
        parsed = json.loads(response_body)

    if not parsed.get("success"):
        raise RuntimeError(f"Submission failed: {response_body}")

    receipt = parsed.get("receipt")
    if not receipt:
        raise RuntimeError(f"Submission succeeded but receipt missing: {response_body}")

    return receipt


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Submit B12 application payload from CI.")
    parser.add_argument("--name", default=os.environ.get("B12_NAME"), required=False)
    parser.add_argument("--email", default=os.environ.get("B12_EMAIL"), required=False)
    parser.add_argument("--resume-link", default=os.environ.get("B12_RESUME_LINK"), required=False)
    parser.add_argument("--repository-link", default=os.environ.get("B12_REPOSITORY_LINK"), required=False)
    parser.add_argument("--action-run-link", default=os.environ.get("B12_ACTION_RUN_LINK"), required=False)
    parser.add_argument(
        "--signing-secret",
        default=os.environ.get("B12_SIGNING_SECRET", DEFAULT_SIGNING_SECRET),
        required=False,
    )
    return parser.parse_args()


def validate_args(args: argparse.Namespace) -> None:
    required_fields = {
        "name": args.name,
        "email": args.email,
        "resume_link": args.resume_link,
        "repository_link": args.repository_link,
        "action_run_link": args.action_run_link,
    }
    missing = [key for key, value in required_fields.items() if not value]
    if missing:
        raise ValueError(f"Missing required fields: {', '.join(missing)}")


def main() -> int:
    args = parse_args()
    try:
        validate_args(args)
        payload = build_payload(
            name=args.name,
            email=args.email,
            resume_link=args.resume_link,
            repository_link=args.repository_link,
            action_run_link=args.action_run_link,
        )
        body_bytes = canonical_json_bytes(payload)
        signature_value = signature_header_value(body_bytes, args.signing_secret)
        receipt = submit(body_bytes, signature_value)
    except (ValueError, RuntimeError, HTTPError, URLError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(f"B12 submission receipt: {receipt}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
