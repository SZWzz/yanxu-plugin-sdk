# yanxu-plugin-sdk

Shared `.yxplugin` package format for Yanxu Story. The marketplace server and the
desktop client both verify packages through this library so the signature rules cannot
drift into two implementations.

```python
from yanxu_plugin_sdk import read_package, verify_package

info = read_package("note_stats-1.0.0.yxplugin")
print(info.manifest["id"], info.fingerprint, info.archive_sha256)
```

Exports:

- `verify_package(blob) -> PackageInfo`
- `read_package(path) -> PackageInfo`
- `pack_package(source, key_path, out) -> PackageInfo`
- `keygen(path)`
- `PackageError` with stable `.code`

Package layout and signature payload are intentionally the same as the application's
current verifier; the JSON manifest is covered semantically and every other file is
covered by SHA-256.

## Develop

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
pytest
ruff check .
```

## License

MIT.
