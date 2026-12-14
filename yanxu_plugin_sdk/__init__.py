"""Shared .yxplugin package verification and signing."""

from .package import (
    ALLOWED_PERMISSIONS,
    MANIFEST_SCHEMAS,
    PACKAGE_SUFFIX,
    PackageError,
    PackageInfo,
    canonical_json,
    fingerprint_of,
    keygen,
    pack_package,
    read_package,
    verify_package,
)

__all__ = [
    "ALLOWED_PERMISSIONS",
    "MANIFEST_SCHEMAS",
    "PACKAGE_SUFFIX",
    "PackageError",
    "PackageInfo",
    "canonical_json",
    "fingerprint_of",
    "keygen",
    "pack_package",
    "read_package",
    "verify_package",
]
