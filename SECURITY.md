# Security Policy

## Privacy & Data Minimization

`agy-usage` is designed to operate with strict least-privilege boundaries:
- Never reads or uploads OAuth access tokens, refresh tokens, API keys, or conversation prompts/responses.
- Never transmits raw email addresses; identity binding uses local HMAC-SHA256 derivation against a per-invitation salt.
- All release binaries and `manifest.json` bundles are Ed25519-signed and SHA-256 verified before installation and at runtime.

## Reporting a Vulnerability

If you discover a security issue in `agy-usage` or its installer, please report it responsibly via GitHub Security Advisories on `RprPayador/agy-family-usage` rather than opening a public issue with exploit details.
