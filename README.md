# agy-family-usage (`agy-usage`)

Official Antigravity family usage plugin for **Windows x64** and **macOS (Apple Silicon `arm64` & Intel `amd64`)**, providing authorized weekly usage reporting, an embedded MCP panel UI, Ed25519 manifest & binary integrity verification, and silent signed auto-updates.

## Quick Install

### Windows x64

#### Option 1: PowerShell One-Liner (No Node.js Required)

```powershell
irm https://github.com/RprPayador/agy-family-usage/releases/latest/download/install.ps1 | iex
```

With an invitation token in one step:

```powershell
& ([scriptblock]::Create((irm https://github.com/RprPayador/agy-family-usage/releases/latest/download/install.ps1))) -Invite "<your-invite>"
```

#### Option 2: `npx` One-Liner (Node.js >= 18)

```powershell
npx --yes agy-usage-installer
npx --yes agy-usage-installer --invite "<your-invite>"
```

### macOS (Apple Silicon `arm64` & Intel `amd64`)

#### Option 1: Shell One-Liner (No Node.js Required)

```bash
curl -fsSL https://github.com/RprPayador/agy-family-usage/releases/latest/download/install.sh | bash
```

With an invitation token in one step:

```bash
curl -fsSL https://github.com/RprPayador/agy-family-usage/releases/latest/download/install.sh | bash -s -- --invite "<your-invite>"
```

#### Option 2: `npx` One-Liner (Node.js >= 18)

```bash
npx --yes agy-usage-installer
npx --yes agy-usage-installer --invite "<your-invite>"
```

#### macOS Notes
- Release zip archives carry POSIX executable permissions (`0755`) and installers automatically clear `com.apple.quarantine` if present.
- Plugin state and auto-update staging live under `~/Library/Application Support/agy-family-usage/` (owner-only `0600` files in a `0700` directory, no repeated Keychain prompts).
- Account email identity is read silently from the macOS login Keychain (`gemini:antigravity-unified` / `gemini:antigravity`) via `/usr/bin/security` — tokens and secrets are never uploaded or logged.
- Background watcher runs detached (`setsid` + `flock`) with the same lazy hook/MCP-triggered lifecycle as Windows (no unsolicited `launchd` login-item popups).
- Data discovery covers `~/.gemini/antigravity*`, `~/Library/Application Support/Antigravity*`, `~/Library/Application Support/orca/agy-sessions`, and `~/.orca/agy-sessions`.

### Optional Custom Mirror

Downloads default strictly to official **GitHub Releases**. If your network requires a custom mirror, opt in explicitly via `--mirror` / `-Mirror` or `AGY_USAGE_MIRROR_URL`:

```bash
npx --yes agy-usage-installer --mirror "https://your-mirror.example/agy-usage"
```

## Official Signed Builds & Integrity Policy

Starting in **`v0.4.6`**, every official release archive contains:
- `agy-usage.exe` (Windows) or `agy-usage` (macOS) with `panel.html` and `prices.json` compiled via `//go:embed` (no loose editable HTML on disk) and an embedded Ed25519 release public key.
- `manifest.json` signed with Ed25519 covering the SHA-256 digests and sizes of the platform binary, `hooks.json`, `mcp_config.json`, and `plugin.json`.

Before every sync and report request, the plugin verifies its own binary digest and on-disk manifest, and presents integrity verification headers (`X-Magpie-Client-Version`, `X-Magpie-Client-Platform`, `X-Magpie-Client-Hash`, `X-Magpie-Client-Manifest-Hash`, `X-Magpie-Client-Manifest-Sig`) to the family service:
- **Official signed builds (`>= 0.4.6`)**: verified and allowed.
- **Unofficial / locally modified builds**: rejected by the family service (`HTTP 403`).

**Please do not locally modify or recompile the plugin for family reporting.** If you find a bug or want a new feature, please open an [Issue](https://github.com/RprPayador/agy-family-usage/issues) or submit a [Pull Request](https://github.com/RprPayador/agy-family-usage/pulls) — see [CONTRIBUTING.md](CONTRIBUTING.md).

## Development & Verification

```powershell
go test -count=1 ./...
go vet ./...
$env:GOOS='darwin'; $env:GOARCH='arm64'; go vet ./...
$env:GOOS='darwin'; $env:GOARCH='amd64'; go vet ./...
node --test panel.test.cjs
```

## Security

See [SECURITY.md](SECURITY.md) for reporting vulnerabilities and understanding our privacy boundaries (no OAuth tokens, refresh tokens, prompts, or raw email addresses are ever uploaded).
