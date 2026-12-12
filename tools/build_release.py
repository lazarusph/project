#!/usr/bin/env python3
"""Build and optionally sign the HEX remote-content manifest.

The Android app verifies the exact manifest bytes and then verifies every
downloaded content file against the SHA-256 value stored in that manifest.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import pathlib
import subprocess
import tempfile


REQUIRED_FILES = {
    "data.json",
    "update.json",
    "skin.json",
    "upgrade_data.json",
    "upgradeskin.json",
    "custom.json",
    "preparation.json",
    "maintenance.json",
    "tutorial.json",
    "dial.json",
    "radiant.json",
    "notif.json",
    "popupdate.json",
    "presentation_ids.json",
}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--content", default="content")
    parser.add_argument("--manifest", default="release/manifest.json")
    parser.add_argument("--signature", default="release/manifest.sig.json")
    parser.add_argument("--private-key")
    parser.add_argument("--revision", type=int)
    parser.add_argument("--minimum-app-version", type=int, default=6)
    return parser.parse_args()


def validate_json(path: pathlib.Path) -> None:
    with path.open("r", encoding="utf-8-sig") as stream:
        json.load(stream)


def next_revision(manifest_path: pathlib.Path, explicit: int | None) -> int:
    if explicit is not None:
        return max(1, explicit)
    try:
        current = json.loads(manifest_path.read_text(encoding="utf-8"))
        return max(1, int(current.get("revision", 0)) + 1)
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return 1


def sign_manifest(manifest_path: pathlib.Path, private_key: pathlib.Path) -> str:
    with tempfile.NamedTemporaryFile(prefix="hex-manifest-", delete=False) as out:
        signature_path = pathlib.Path(out.name)
    try:
        subprocess.run(
            [
                "openssl",
                "dgst",
                "-sha256",
                "-sign",
                str(private_key),
                "-out",
                str(signature_path),
                str(manifest_path),
            ],
            check=True,
        )
        return base64.b64encode(signature_path.read_bytes()).decode("ascii")
    finally:
        try:
            signature_path.unlink()
        except OSError:
            pass


def main() -> None:
    args = parse_args()
    content_dir = pathlib.Path(args.content)
    manifest_path = pathlib.Path(args.manifest)
    signature_path = pathlib.Path(args.signature)

    if not content_dir.is_dir():
        raise SystemExit(f"Missing content directory: {content_dir}")

    files: dict[str, dict[str, object]] = {}
    for path in sorted(content_dir.glob("*.json")):
        validate_json(path)
        payload = path.read_bytes()
        files[path.name] = {
            "path": path.as_posix(),
            "sha256": hashlib.sha256(payload).hexdigest(),
            "bytes": len(payload),
            "required": path.name in REQUIRED_FILES,
        }

    missing = sorted(REQUIRED_FILES.difference(files))
    if missing:
        raise SystemExit("Missing required content: " + ", ".join(missing))

    revision = next_revision(manifest_path, args.revision)
    manifest = {
        "schema": 1,
        "channel": "stable",
        "revision": revision,
        "generated_at": dt.datetime.now(dt.timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z"),
        "minimum_app_version": max(1, args.minimum_app_version),
        "files": files,
    }

    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    private_key_value = args.private_key or os.environ.get("HEX_CONTENT_PRIVATE_KEY")
    if not private_key_value:
        raise SystemExit("A private signing key is required.")
    private_key = pathlib.Path(private_key_value)
    if not private_key.is_file():
        raise SystemExit(f"Private signing key not found: {private_key}")

    signature = {
        "schema": 1,
        "algorithm": "SHA256withRSA",
        "key_id": "hex-content-2026-01",
        "signature": sign_manifest(manifest_path, private_key),
    }
    signature_path.parent.mkdir(parents=True, exist_ok=True)
    signature_path.write_text(
        json.dumps(signature, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    print(f"Built revision {revision} with {len(files)} verified JSON files.")


if __name__ == "__main__":
    main()
