#!/usr/bin/env python3
"""Verify a downloaded S3 batch and optionally replay it to Victoria."""
import argparse
import hashlib
import json
import subprocess
from pathlib import Path
from urllib.parse import urlsplit


MAX_PAYLOAD = 4 << 20
MAX_BUNDLE_PAYLOAD = 16 << 20
MAX_HEADER_BYTES = 1 << 20
ROUTES = {
    "/v1/metrics": "/opentelemetry/v1/metrics",
    "/insert/opentelemetry/v1/metrics": "/opentelemetry/v1/metrics",
    "/api/v1/write": "/api/v1/write",
    "/insert/jsonline": "/insert/jsonline",
    "/v1/logs": "/insert/opentelemetry/v1/logs",
    "/insert/opentelemetry/v1/logs": "/insert/opentelemetry/v1/logs",
    "/v1/traces": "/insert/opentelemetry/v1/traces",
    "/insert/opentelemetry/v1/traces": "/insert/opentelemetry/v1/traces",
}
ALLOWED_HEADERS = {
    "content-type", "content-encoding", "x-prometheus-remote-write-version",
    "vl-stream-fields", "vl-time-field", "vl-msg-field", "accountid", "projectid",
}


def read_batch_entries(filename):
    with filename.open("rb") as obj:
        line = obj.readline(MAX_HEADER_BYTES)
        if not line.endswith(b"\n"):
            raise ValueError("missing metadata")
        meta = json.loads(line)
        version = meta["version"]
        if version not in {1, 2}:
            raise ValueError("unsupported archive version or route")
        max_len = MAX_PAYLOAD if version == 1 else MAX_BUNDLE_PAYLOAD
        payload = obj.read(max_len + 1)
    if not 0 < len(payload) <= max_len or len(payload) != meta["size"]:
        raise ValueError("invalid payload length")
    if hashlib.sha256(payload).hexdigest() != meta["sha256"]:
        raise ValueError("payload checksum mismatch")
    if version == 1:
        if meta["path"] not in ROUTES:
            raise ValueError("unsupported archive version or route")
        return [(meta, payload)]

    entries = meta.get("entries")
    if not isinstance(entries, list) or not entries:
        raise ValueError("missing bundle entries")
    if meta.get("count") not in {None, len(entries)}:
        raise ValueError("bundle entry count mismatch")
    items = []
    offset = 0
    for entry in entries:
        if entry["path"] not in ROUTES:
            raise ValueError(f"unsupported archive route {entry['path']}")
        size = int(entry["size"])
        if size <= 0 or size > MAX_PAYLOAD or offset + size > len(payload):
            raise ValueError("invalid bundle entry length")
        chunk = payload[offset:offset + size]
        if hashlib.sha256(chunk).hexdigest() != entry["sha256"]:
            raise ValueError("bundle entry checksum mismatch")
        items.append((entry, chunk))
        offset += size
    if offset != len(payload):
        raise ValueError("trailing bytes in bundle payload")
    return items


def read_batch(filename):
    items = read_batch_entries(filename)
    return items[0]


def replay(target, netrc, meta, payload):
    cmd = [
        "curl", "--disable", "--silent", "--show-error", "--fail", "--max-time", "60",
        "--output", "/dev/null", "--write-out", "%{http_code}", "--data-binary", "@-",
    ]
    if netrc:
        cmd += ["--netrc-file", str(netrc)]
    for name, values in meta["headers"].items():
        if name.lower() not in ALLOWED_HEADERS:
            continue
        for value in values:
            if "\r" in value or "\n" in value:
                raise ValueError("invalid HTTP header")
            cmd += ["--header", f"{name}: {value}"]
    result = subprocess.run(
        [*cmd, "--", target.rstrip("/") + ROUTES[meta["path"]]],
        input=payload, check=True, stdout=subprocess.PIPE,
    )
    if result.stdout not in {b"200", b"204"}:
        raise ValueError(f"unexpected ingestion response {result.stdout.decode()}")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("object", type=Path)
    cli.add_argument("--target", help="base URL for the corresponding Victoria query node")
    cli.add_argument("--netrc", type=Path, help="protected curl authentication file")
    args = cli.parse_args()
    if args.netrc and (not args.target or args.netrc.stat().st_mode & 0o077):
        cli.error("--netrc requires a target and a private file")
    if args.target:
        target = urlsplit(args.target)
        if (
            not target.hostname or target.username or target.query or target.fragment
            or target.path not in {"", "/"}
            or (
                target.scheme != "https"
                and not (target.scheme == "http" and target.hostname in {"127.0.0.1", "::1"})
            )
        ):
            cli.error("--target must be an HTTPS origin or loopback HTTP origin")
    try:
        items = read_batch_entries(args.object)
        total_bytes = 0
        for meta, payload in items:
            if args.target:
                replay(args.target, args.netrc, meta, payload)
            total_bytes += len(payload)
        action = "replayed" if args.target else "verified"
        if len(items) == 1:
            print(f"{action} {items[0][0]['path']} {total_bytes} bytes")
        else:
            print(f"{action} {len(items)} entries {total_bytes} bytes")
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as exc:
        cli.exit(1, f"replay: {exc}\n")


if __name__ == "__main__":
    main()
