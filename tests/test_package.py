from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import pytest

from yanxu_plugin_sdk import (
    PackageError,
    keygen,
    pack_package,
    read_package,
    verify_package,
)


def _source(tmp_path: Path, manifest: dict | None = None) -> Path:
    source = tmp_path / "plugin-source"
    (source / "plugin").mkdir(parents=True)
    (source / "plugin" / "__init__.py").write_text("", encoding="utf-8")
    (source / "plugin" / "main.py").write_text(
        "class Plugin:\n    name = 'Demo'\n", encoding="utf-8"
    )
    (source / "README.md").write_text("# Demo\n", encoding="utf-8")
    data = manifest or {
        "schema": 1,
        "id": "demo_plugin",
        "name": "Demo",
        "version": "1.0.0",
        "entry": "plugin.main:Plugin",
        "publisher": "Yanxu Story",
        "permissions": ["notes:read", "log"],
        "marketplace": {"min_app_version": "0.6.3"},
    }
    (source / "manifest.json").write_text(json.dumps(data), encoding="utf-8")
    return source


def test_pack_verify_and_read_round_trip(tmp_path: Path):
    key = tmp_path / "key.json"
    material = keygen(key)
    source = _source(tmp_path)

    package = tmp_path / "demo.yxplugin"
    info = pack_package(source, key, package)

    assert info.plugin_id == "demo_plugin"
    assert info.fingerprint == material["fingerprint"]
    assert "plugin/main.py" in info.files
    assert "manifest.json" not in info.files
    assert info.manifest["marketplace"]["min_app_version"] == "0.6.3"

    from_disk = read_package(package)
    assert from_disk.archive_sha256 == info.archive_sha256
    assert from_disk.fingerprint == info.fingerprint


def test_tampering_any_byte_is_rejected(tmp_path: Path):
    key = tmp_path / "key.json"
    keygen(key)
    source = _source(tmp_path)
    package = tmp_path / "demo.yxplugin"
    pack_package(source, key, package)

    with zipfile.ZipFile(package) as original:
        entries = {info.filename: original.read(info) for info in original.infolist()}
    entries["plugin/main.py"] += b"\n# tampered\n"
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in entries.items():
            archive.writestr(name, content)

    with pytest.raises(PackageError) as caught:
        verify_package(buffer.getvalue())
    assert caught.value.code == "invalid_signature"


def test_unknown_permissions_are_refused_before_signing(tmp_path: Path):
    key = tmp_path / "key.json"
    keygen(key)
    source = _source(tmp_path, {
        "schema": 1, "id": "demo_plugin", "name": "Demo", "version": "1.0.0",
        "entry": "plugin.main:Plugin", "publisher": "Yanxu Story",
        "permissions": ["root"],
    })

    with pytest.raises(PackageError) as caught:
        pack_package(source, key, tmp_path / "demo.yxplugin")
    assert caught.value.code == "unknown_permission"


def test_missing_entry_module_is_refused(tmp_path: Path):
    key = tmp_path / "key.json"
    keygen(key)
    source = _source(tmp_path, {
        "schema": 1, "id": "demo_plugin", "name": "Demo", "version": "1.0.0",
        "entry": "plugin.missing:Plugin", "publisher": "Yanxu Story",
        "permissions": ["log"],
    })

    with pytest.raises(PackageError) as caught:
        pack_package(source, key, tmp_path / "demo.yxplugin")
    assert caught.value.code == "entry_missing"


def test_pack_excludes_repository_files(tmp_path: Path):
    key = tmp_path / "key.json"
    keygen(key)
    source = _source(tmp_path)
    (source / "tests").mkdir()
    (source / "tests" / "test_x.py").write_text("x = 1\n", encoding="utf-8")

    info = pack_package(source, key, tmp_path / "demo.yxplugin")

    assert not any(path.startswith("tests/") for path in info.files)


def test_provider_read_permission_is_part_of_the_format(tmp_path: Path):
    key = tmp_path / "key.json"
    keygen(key)
    source = _source(tmp_path, {
        "schema": 1, "id": "demo_plugin", "name": "Demo", "version": "1.0.0",
        "entry": "plugin.main:Plugin", "publisher": "Yanxu Story",
        "permissions": ["provider:read", "network", "log"],
    })

    info = pack_package(source, key, tmp_path / "demo.yxplugin")

    assert info.manifest["permissions"] == ["provider:read", "network", "log"]
