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
import re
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
    if not isinstance(document.get("hero"), str) or not document["hero"].strip():
        raise SystemExit(f"Hero recipe has no hero name: {path}")
    schema = document.get("schema")
    engine = document.get("engine")
    if schema == 2 and engine == "installed_resource_v1":
        validate_installed_resource_recipe(path, document)
        return
    if schema != 1 or engine != "zip_recipe_v1":
        raise SystemExit(f"Unsupported hero recipe schema: {path}")
    validate_legacy_zip_recipe(path, document)


def validate_legacy_zip_recipe(path: pathlib.Path, document: dict) -> None:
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


def validate_installed_resource_recipe(path: pathlib.Path, document: dict) -> None:
    allowed_root = {
        "schema", "engine", "revision", "hero", "hero_id", "codename",
        "enabled", "policy", "skins", "notes",
    }
    unexpected = sorted(set(document).difference(allowed_root))
    if unexpected:
        raise SystemExit(
            f"Installed-resource recipe has unsupported fields {unexpected}: {path}"
        )
    hero_id = document.get("hero_id")
    if not isinstance(hero_id, int) or hero_id <= 0:
        raise SystemExit(f"Installed-resource recipe has invalid hero_id: {path}")
    codename = document.get("codename")
    if not isinstance(codename, str) \
            or re.fullmatch(r"[a-z0-9_]{2,64}", codename) is None:
        raise SystemExit(f"Installed-resource recipe has invalid codename: {path}")
    revision = document.get("revision")
    if not isinstance(revision, str) or not revision.strip() or len(revision) > 96:
        raise SystemExit(f"Installed-resource recipe has invalid revision: {path}")
    if not isinstance(document.get("enabled", True), bool):
        raise SystemExit(f"Installed-resource enabled flag must be boolean: {path}")

    policy = document.get("policy", {})
    if not isinstance(policy, dict) \
            or set(policy).difference({"art", "audio", "ui", "presentation"}):
        raise SystemExit(f"Installed-resource policy is invalid: {path}")
    for name in ("art", "audio", "ui", "presentation"):
        if name in policy and not isinstance(policy[name], bool):
            raise SystemExit(f"Installed-resource policy {name} must be boolean: {path}")
    if policy.get("art", True) is not True:
        raise SystemExit(f"Installed-resource recipes must include Art: {path}")

    skins = document.get("skins")
    if not isinstance(skins, list) or not 2 <= len(skins) <= 128:
        raise SystemExit(f"Installed-resource skin list is invalid: {path}")
    ids: set[int] = set()
    ui_ids: set[int] = set()
    variants: set[str] = set()
    base_count = 0
    for index, skin in enumerate(skins):
        label = f"{path}: skin {index + 1}"
        if not isinstance(skin, dict) \
                or set(skin).difference({
                    "name", "id", "variant", "effect_variant", "ui_id"
                }):
            raise SystemExit(f"{label} has unsupported metadata")
        name = skin.get("name")
        skin_id = skin.get("id")
        variant = skin.get("variant")
        effect_variant = skin.get("effect_variant", variant)
        ui_id = skin.get("ui_id")
        if not isinstance(name, str) or not name.strip() or len(name) > 96:
            raise SystemExit(f"{label} has an invalid name")
        if not isinstance(skin_id, int) or skin_id <= 0 or skin_id in ids:
            raise SystemExit(f"{label} has an invalid or duplicate skin ID")
        if not isinstance(ui_id, int) or ui_id <= 0 or ui_id in ui_ids:
            raise SystemExit(f"{label} has an invalid or duplicate UI ID")
        if not isinstance(variant, str) \
                or re.fullmatch(r"base|[0-9]{2}", variant) is None \
                or variant in variants:
            raise SystemExit(f"{label} has an invalid or duplicate variant")
        if not isinstance(effect_variant, str) \
                or re.fullmatch(r"base|[0-9]{2}", effect_variant) is None:
            raise SystemExit(f"{label} has an invalid effect_variant")
        ids.add(skin_id)
        ui_ids.add(ui_id)
        variants.add(variant)
        if variant == "base":
            base_count += 1
    if base_count != 1:
        raise SystemExit(f"Installed-resource recipe needs exactly one base skin: {path}")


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
