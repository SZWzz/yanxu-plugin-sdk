# Changelog

## 0.2.0 — 2026-12-15

- Add the `provider:read` permission: a plugin may ask the host for a model
  provider's API key through the host API. The host still decides which
  provider and whether the caller has the permission.

## 0.1.0 — 2026-12-14

- Initial shared `.yxplugin` verification/packing library.
- Manifest schemas 1 and 2, Ed25519 payload schema 1.
- Archive safety, permissions, marketplace metadata validation.
