"""The shared ``.yxplugin`` package format.

The manifest is covered semantically (reformatting it does not invalidate a signature);
every other file is covered by SHA-256. Payload schema 1 is intentionally frozen even
when the manifest schema evolves.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import zipfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

PACKAGE_SUFFIX = ".yxplugin"
SIGNATURE_SCHEMA = 1
MANIFEST_SCHEMAS = frozenset({1, 2})
MAX_PACKAGE_BYTES = 20 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 80 * 1024 * 1024
MAX_ENTRIES = 2_000
MAX_FILE_BYTES = 20 * 1024 * 1024

ALLOWED_PERMISSIONS = frozenset({
    "notes:read",
    "notes:write",
    "network",
    "storage",
    "log",
    "agent:tools",
    "ui:pages",
    "story:read",
    "story:propose",
    "provider:read",
})
ROOT_FILES = frozenset({"manifest.json", "signature.json"})
ROOT_PREFIXES = ("plugin/", "wheels/")
ROOT_EXTRA = frozenset({"README.md", "README.txt", "LICENSE", "LICENSE.md", "NOTICE"})
PACKAGED_ROOT_FILES = frozenset({"manifest.json", "README.md", "README.txt", "LICENSE", "LICENSE.md", "NOTICE"})
PACKAGED_PREFIXES = ("plugin/", "wheels/")

_ID_RE = re.compile(r"^[a-z][a-z0-9_]{1,63}$")
_VERSION_RE = re.compile(r"^[0-9]+(?:\.[0-9]+){1,3}(?:[-+][0-9A-Za-z.-]+)?$")
_ENTRY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*:[A-Za-z_][A-Za-z0-9_]*$")


class PackageError(ValueError):
    """A package the caller must refuse; ``code`` is stable for the HTTP layer."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class PackageInfo:
    manifest: dict[str, Any]
    fingerprint: str
    key_id: str
    public_key_b64: str
    archive_sha256: str
    files: dict[str, str]
    archive: bytes

    @property
    def plugin_id(self) -> str:
        return str(self.manifest["id"])

    @property
    def version(self) -> str:
        return str(self.manifest["version"])


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def fingerprint_of(public_key_b64: str) -> str:
    return "sha256:" + hashlib.sha256(base64.b64decode(public_key_b64)).hexdigest()


def _safe_name(name: str) -> bool:
    if name.startswith(("/", "\\")) or "\\" in name or "\x00" in name:
        return False
    if re.match(r"^[A-Za-z]:", name):
        return False
    return all(part not in ("", ".", "..") for part in name.split("/"))


def _entry_path(entry: str) -> str:
    return entry.split(":", 1)[0].replace(".", "/")


def validate_manifest(manifest: dict[str, Any]) -> None:
    if not isinstance(manifest, dict):
        raise PackageError("invalid_manifest", "manifest must be an object")
    if manifest.get("schema") not in MANIFEST_SCHEMAS:
        raise PackageError("unsupported_schema", "unsupported manifest schema")
    for field in ("id", "name", "version", "entry", "publisher"):
        value = manifest.get(field)
        if not isinstance(value, str) or not value.strip():
            raise PackageError("invalid_manifest", f"manifest.{field} is required")
    if not _ID_RE.match(manifest["id"]):
        raise PackageError("invalid_manifest", "manifest.id must be lowercase letters/digits/underscore")
    if not _VERSION_RE.match(manifest["version"]):
        raise PackageError("invalid_manifest", "manifest.version is not a valid version")
    if not _ENTRY_RE.match(manifest["entry"]):
        raise PackageError("invalid_manifest", "manifest.entry must be package.module:Class")

    permissions = manifest.get("permissions", [])
    if not isinstance(permissions, list) or not all(isinstance(item, str) for item in permissions):
        raise PackageError("invalid_manifest", "manifest.permissions must be a string list")
    unknown = sorted(set(permissions) - ALLOWED_PERMISSIONS)
    if unknown:
        raise PackageError("unknown_permission", f"unknown permissions: {', '.join(unknown)}")
    if "notes:write" in permissions and "notes:read" not in permissions:
        raise PackageError("invalid_manifest", "notes:write requires notes:read")

    contributes = manifest.get("contributes")
    if contributes is not None and manifest.get("schema") != 2:
        raise PackageError("invalid_manifest", "contributes requires schema 2")
    if contributes is not None:
        if not isinstance(contributes, dict):
            raise PackageError("invalid_manifest", "contributes must be an object")
        tools = contributes.get("tools", [])
        if tools and (not isinstance(tools, list) or "agent:tools" not in permissions):
            raise PackageError("invalid_manifest", "tools require the agent:tools permission")
        pages = contributes.get("pages", [])
        if pages and (not isinstance(pages, list) or "ui:pages" not in permissions):
            raise PackageError("invalid_manifest", "pages require the ui:pages permission")

    marketplace = manifest.get("marketplace")
    if marketplace is not None:
        if not isinstance(marketplace, dict):
            raise PackageError("invalid_manifest", "marketplace must be an object")
        min_app = marketplace.get("min_app_version")
        if min_app is not None and not isinstance(min_app, str):
            raise PackageError("invalid_manifest", "marketplace.min_app_version must be a string")
        platforms = marketplace.get("platforms")
        if platforms is not None and (not isinstance(platforms, list) or not all(isinstance(p, str) for p in platforms)):
            raise PackageError("invalid_manifest", "marketplace.platforms must be a string list")


def _read_archive(archive: zipfile.ZipFile) -> dict[str, bytes]:
    if len(archive.infolist()) > MAX_ENTRIES:
        raise PackageError("too_large", "package has too many entries")
    files: dict[str, bytes] = {}
    total = 0
    for info in archive.infolist():
        if info.is_dir():
            continue
        name = info.filename
        if not _safe_name(name):
            raise PackageError("unsafe_path", f"unsafe path: {name}")
        if info.flag_bits & 0x1:
            raise PackageError("encrypted_archive", "encrypted archives are not supported")
        mode = (info.external_attr >> 16) & 0o170000
        if mode == 0o120000:
            raise PackageError("unsafe_path", "symlinks are not allowed")
        if info.file_size > MAX_FILE_BYTES or total + info.file_size > MAX_UNCOMPRESSED_BYTES:
            raise PackageError("too_large", "package expands too much")
        if name in files:
            raise PackageError("duplicate_entry", f"duplicate entry: {name}")
        if not (name in ROOT_FILES or name in ROOT_EXTRA or name.startswith(ROOT_PREFIXES)):
            raise PackageError("unsafe_path", f"unexpected top-level file: {name}")
        files[name] = archive.read(info)
        total += info.file_size
    return files


def verify_package(blob: bytes) -> PackageInfo:
    if len(blob) > MAX_PACKAGE_BYTES:
        raise PackageError("too_large", "package exceeds 20 MB")
    try:
        archive = zipfile.ZipFile(io.BytesIO(blob))
    except zipfile.BadZipFile as exc:
        raise PackageError("invalid_archive", "not a valid .yxplugin zip") from exc
    with archive:
        files = _read_archive(archive)
    if "manifest.json" not in files:
        raise PackageError("missing_manifest", "package is missing manifest.json")
    if "signature.json" not in files:
        raise PackageError("missing_signature", "package is not signed")
    try:
        manifest = json.loads(files["manifest.json"].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PackageError("invalid_manifest", "manifest.json is not valid JSON") from exc
    validate_manifest(manifest)
    entry = _entry_path(manifest["entry"])
    if f"{entry}.py" not in files and f"{entry}/__init__.py" not in files:
        raise PackageError("entry_missing", f"entry module is missing: {entry}")

    try:
        signature = json.loads(files["signature.json"].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PackageError("invalid_signature", "signature.json is not valid JSON") from exc
    if not isinstance(signature, dict) or signature.get("algorithm") != "ed25519":
        raise PackageError("invalid_signature", "unsupported signature")
    public_b64 = signature.get("public_key")
    signature_b64 = signature.get("signature")
    if not isinstance(public_b64, str) or not isinstance(signature_b64, str):
        raise PackageError("invalid_signature", "signature.json is incomplete")
    fingerprint = fingerprint_of(public_b64)
    if signature.get("key_id") and signature["key_id"] != fingerprint:
        raise PackageError("invalid_signature", "key_id does not match the public key")

    hashes = {
        path: hashlib.sha256(content).hexdigest()
        for path, content in files.items()
        if path not in {"manifest.json", "signature.json"}
    }
    payload = {"schema": SIGNATURE_SCHEMA, "manifest": manifest, "files": hashes}
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(public_b64, validate=True)).verify(
            base64.b64decode(signature_b64, validate=True), canonical_json(payload)
        )
    except (InvalidSignature, ValueError) as exc:
        raise PackageError("invalid_signature", "package signature does not match") from exc

    return PackageInfo(
        manifest=manifest,
        fingerprint=fingerprint,
        key_id=str(signature.get("key_id") or fingerprint),
        public_key_b64=public_b64,
        archive_sha256=hashlib.sha256(blob).hexdigest(),
        files=hashes,
        archive=blob,
    )


def read_package(path: str | Path) -> PackageInfo:
    source = Path(path)
    try:
        size = source.stat().st_size
    except OSError as exc:
        raise PackageError("missing_package", f"cannot read package: {source}") from exc
    if size > MAX_PACKAGE_BYTES:
        raise PackageError("too_large", "package exceeds 20 MB")
    return verify_package(source.read_bytes())


def _key_material(private: Ed25519PrivateKey) -> dict[str, str]:
    raw_private = private.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    raw_public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    public_b64 = base64.b64encode(raw_public).decode("ascii")
    return {
        "algorithm": "ed25519",
        "private_key": base64.b64encode(raw_private).decode("ascii"),
        "public_key": public_b64,
        "fingerprint": fingerprint_of(public_b64),
    }


def keygen(out: str | Path) -> dict[str, str]:
    material = _key_material(Ed25519PrivateKey.generate())
    path = Path(out)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(material, indent=2) + "\n", encoding="utf-8")
    os.chmod(path, 0o600)
    return material


def _read_key(path: str | Path) -> Ed25519PrivateKey:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if data.get("algorithm") != "ed25519" or not isinstance(data.get("private_key"), str):
        raise PackageError("invalid_key", "not an ed25519 key generated by keygen")
    return Ed25519PrivateKey.from_private_bytes(base64.b64decode(data["private_key"]))


def _package_files(source: Path) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    for path in sorted(source.rglob("*")):
        if not path.is_file() or path.name == "signature.json":
            continue
        relative = path.relative_to(source).as_posix()
        if relative not in PACKAGED_ROOT_FILES and not relative.startswith(PACKAGED_PREFIXES):
            continue
        if not _safe_name(relative):
            raise PackageError("unsafe_path", f"unsafe path: {relative}")
        files[relative] = path.read_bytes()
    if "manifest.json" not in files:
        raise PackageError("missing_manifest", "source root must contain manifest.json")
    return files


def pack_package(source: str | Path, key_path: str | Path, out: str | Path) -> PackageInfo:
    files = _package_files(Path(source))
    manifest = json.loads(files["manifest.json"].decode("utf-8"))
    validate_manifest(manifest)
    entry = _entry_path(manifest["entry"])
    if f"{entry}.py" not in files and f"{entry}/__init__.py" not in files:
        raise PackageError("entry_missing", f"entry module is missing: {entry}")

    private = _read_key(key_path)
    public_b64 = base64.b64encode(
        private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).decode("ascii")
    hashes = {
        path: hashlib.sha256(content).hexdigest()
        for path, content in files.items()
        if path not in {"manifest.json", "signature.json"}
    }
    payload = {"schema": SIGNATURE_SCHEMA, "manifest": manifest, "files": hashes}
    signature = private.sign(canonical_json(payload))
    signature_doc = {
        "algorithm": "ed25519",
        "key_id": fingerprint_of(public_b64),
        "public_key": public_b64,
        "signature": base64.b64encode(signature).decode("ascii"),
        "signed_at": datetime.now(UTC).isoformat(),
    }

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for relative, content in files.items():
            info = zipfile.ZipInfo(relative, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, content)
        archive.writestr("signature.json", json.dumps(signature_doc, ensure_ascii=False, indent=2) + "\n")

    blob = buffer.getvalue()
    info = verify_package(blob)
    target = Path(out)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(blob)
    return info
