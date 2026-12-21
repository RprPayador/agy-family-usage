# Contributing to `agy-family-usage`

Thank you for helping improve `agy-family-usage`!

## Why Submit a PR Instead of Running a Modified Local Build?

Starting with `v0.4.6`, the family usage service verifies official Ed25519-signed releases and rejects modified or self-compiled binaries (`HTTP 403`) to maintain fair accounting across shared family pools. If you want a bug fix, UI enhancement, or new metric, submitting an Issue or Pull Request lets us review, merge, and publish an official signed release for everyone.

## Workflow

1. Fork `RprPayador/agy-family-usage` and create a feature branch from `main`.
2. Make focused changes and add unit tests (`go test -count=1 ./...`, `node --test panel.test.cjs`).
3. Ensure zero personal data, emails, invite tokens, private keys, or hardcoded server IPs appear in your diff.
4. Open a Pull Request describing the change and test results.

## Code Quality Checks

```powershell
gofmt -l .
go vet ./...
go test -count=1 ./...
node --test panel.test.cjs
node --check installer/bin/cli.mjs
```
