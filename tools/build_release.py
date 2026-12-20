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
from urllib.parse import urlparse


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


def validate_hero_recipe(path: pathlib.Path) -> None:
    with path.open("r", encoding="utf-8-sig") as stream:
        document = json.load(stream)
    if not isinstance(document, dict):
        raise SystemExit(f"Hero recipe must be an object: {path}")
    if document.get("schema") != 1 or document.get("engine") != "zip_recipe_v1":
        raise SystemExit(f"Unsupported hero recipe schema: {path}")
    if not isinstance(document.get("hero"), str) or not document["hero"].strip():
        raise SystemExit(f"Hero recipe has no hero name: {path}")
    conversions = document.get("conversions")
    if not isinstance(conversions, list) or len(conversions) > 256:
        raise SystemExit(f"Hero recipe conversions are invalid: {path}")
    identities: set[tuple[int, int]] = set()
    for index, row in enumerate(conversions):
        label = f"{path}: conversion {index + 1}"
        if not isinstance(row, dict):
            raise SystemExit(f"{label} must be an object")
        if not isinstance(row.get("from"), str) or not row["from"].strip():
            raise SystemExit(f"{label} has no source name")
        if not isinstance(row.get("to"), str) or not row["to"].strip():
            raise SystemExit(f"{label} has no replacement name")
        from_id, to_id = row.get("from_id"), row.get("to_id")
        if not isinstance(from_id, int) or from_id <= 0 \
                or not isinstance(to_id, int) or to_id <= 0 or from_id == to_id:
            raise SystemExit(f"{label} has invalid skin IDs")
        identity = (from_id, to_id)
        if identity in identities:
            raise SystemExit(f"{label} duplicates an existing ID pair")
        identities.add(identity)
        if row.get("enabled", True) is False:
            continue
        archive = row.get("archive")
        if not isinstance(archive, str) or len(archive) > 2048:
            raise SystemExit(f"{label} has no archive URL")
        parsed = urlparse(archive)
        if parsed.scheme != "https" or not parsed.netloc \
                or parsed.username is not None or parsed.password is not None \
                or not parsed.path.lower().endswith(".zip"):
            raise SystemExit(f"{label} archive must be an HTTPS ZIP URL")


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
    source_paths = list(sorted(content_dir.glob("*.json")))
    heroes_dir = content_dir.parent / "heroes"
    if heroes_dir.is_dir():
        source_paths.extend(sorted(heroes_dir.glob("*.json")))
    for path in source_paths:
        validate_json(path)
        is_hero_recipe = path.parent == heroes_dir
        if is_hero_recipe:
            validate_hero_recipe(path)
        payload = path.read_bytes()
        key = f"heroes/{path.name}" if is_hero_recipe else path.name
        files[key] = {
            "path": path.as_posix(),
            "sha256": hashlib.sha256(payload).hexdigest(),
            "bytes": len(payload),
            "required": not is_hero_recipe and path.name in REQUIRED_FILES,
        }

    content_names = {name for name in files if "/" not in name}
    missing = sorted(REQUIRED_FILES.difference(content_names))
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
