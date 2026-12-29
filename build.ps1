param(
    [string]$Output = (Join-Path $PSScriptRoot 'dist'),
    [ValidatePattern('^$|^[a-f0-9]{64}$')][string]$UpdatePublicKey = '',
    [string]$SigningKey = '',
    [ValidateSet('', 'v1', 'v2', 'agy-family-usage/manifest/v1', 'agy-family-usage/manifest/v2')][string]$ManifestSchema = '',
    [switch]$ServerManifestV2Ready,
    [string]$ServerRepo = $env:AGY_MAGPIE_SERVER_REPO,
    [string[]]$Platforms = @('windows-amd64', 'darwin-arm64', 'darwin-amd64'),
    [switch]$AllowUnsigned
)
$ErrorActionPreference = 'Stop'
$destination = [IO.Path]::GetFullPath($Output)
$previous = @{}
foreach ($key in 'GOOS','GOARCH','CGO_ENABLED','GOWORK') {
    $previous[$key] = [Environment]::GetEnvironmentVariable($key)
}

function Write-MacConfigs {
    param([Parameter(Mandatory = $true)][string]$StageDir)
    $hooks = @'
{
  "agy-family-usage": {
    "SessionStart": [
      {
        "type": "command",
        "command": "./agy-usage hook",
        "timeout": 15
      }
    ],
    "PreInvocation": [
      {
        "type": "command",
        "command": "./agy-usage hook",
        "timeout": 15
      }
    ],
    "PostInvocation": [
      {
        "type": "command",
        "command": "./agy-usage hook",
        "timeout": 15
      }
    ],
    "Stop": [
      {
        "type": "command",
        "command": "./agy-usage hook",
        "timeout": 20
      }
    ]
  }
}
'@
    $mcp = @'
{
  "mcpServers": {
    "family": {
      "command": "./agy-usage",
      "args": ["mcp"],
      "cwd": "${PLUGIN_ROOT}"
    }
  }
}
'@
    [IO.File]::WriteAllText((Join-Path $StageDir 'hooks.json'), $hooks.Replace("`r`n", "`n") + "`n", [Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText((Join-Path $StageDir 'mcp_config.json'), $mcp.Replace("`r`n", "`n") + "`n", [Text.UTF8Encoding]::new($false))
}

function New-PosixZip {
    param(
        [Parameter(Mandatory = $true)][string]$StageDir,
        [Parameter(Mandatory = $true)][string]$ZipPath,
        [Parameter(Mandatory = $true)][string]$ExecutableName
    )
    $py = Get-Command python3 -ErrorAction SilentlyContinue
    if (-not $py) { $py = Get-Command python -ErrorAction SilentlyContinue }
    if (-not $py) { throw 'Python 3 is required to package POSIX zip archives with executable permissions (0755).' }
    $script = @'
import os, sys, zipfile
stage, zip_path, exe_name = sys.argv[1], sys.argv[2], sys.argv[3]
if os.path.exists(zip_path):
    os.remove(zip_path)
with zipfile.ZipFile(zip_path, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
    for name in sorted(os.listdir(stage)):
        full = os.path.join(stage, name)
        if not os.path.isfile(full):
            continue
        with open(full, 'rb') as f:
            data = f.read()
        info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        info.create_system = 3  # Unix
        mode = 0o100755 if name == exe_name else 0o100644
        info.external_attr = mode << 16
        zf.writestr(info, data)
'@
    & $py.Source -c $script $StageDir $ZipPath $ExecutableName
    if ($LASTEXITCODE) { throw "Failed to create POSIX zip: $ZipPath" }
}

Push-Location -LiteralPath $PSScriptRoot
try {
    [IO.Directory]::CreateDirectory($destination) | Out-Null
    $manifest = Get-Content -LiteralPath 'plugin.json' -Raw -Encoding UTF8 | ConvertFrom-Json
    $ver = $manifest.version

    if (-not $ManifestSchema -and $env:AGY_MANIFEST_SCHEMA) {
        $ManifestSchema = $env:AGY_MANIFEST_SCHEMA.Trim()
    }
    if (-not $ManifestSchema) {
        $isBelowV2 = $false
        if ($ver -match '^(\d+)\.(\d+)\.(\d+)$') {
            $parts = @([int]$Matches[1], [int]$Matches[2], [int]$Matches[3])
            $min = @(0, 4, 23)
            for ($i = 0; $i -lt 3; $i++) {
                if ($parts[$i] -ne $min[$i]) {
                    $isBelowV2 = ($parts[$i] -lt $min[$i])
                    break
                }
            }
        }
        $ManifestSchema = if ($isBelowV2) { 'v1' } else { 'v2' }
    }
    if ($ManifestSchema -notin @('v1', 'v2', 'agy-family-usage/manifest/v1', 'agy-family-usage/manifest/v2')) {
        throw "Invalid -ManifestSchema: $ManifestSchema (expected v1 or v2)"
    }

    if (-not $SigningKey -and -not $AllowUnsigned) {
        throw 'Release builds require -SigningKey to generate signed manifest.json artifacts (pass -AllowUnsigned only for local development builds).'
    }

    if ($SigningKey) {
        $gateArgs = @('run', './cmd/agy-release', 'gate', '--version', $ver, '--manifest-schema', $ManifestSchema)
        if ($ServerManifestV2Ready -or $env:AGY_SERVER_MANIFEST_V2_READY -in @('1', 'true', 'TRUE')) {
            $gateArgs += '--server-manifest-v2-ready'
        }
        if ($ServerRepo) {
            $gateArgs += @('--server-repo', $ServerRepo)
        }
        & go @gateArgs
        if ($LASTEXITCODE) { throw "Release gate failed for version $ver" }
    }

    if ($SigningKey -and -not $UpdatePublicKey) {
        $UpdatePublicKey = (go run ./cmd/agy-release public $SigningKey).Trim()
        if ($LASTEXITCODE -or -not ($UpdatePublicKey -match '^[a-f0-9]{64}$')) {
            throw 'Failed to derive Ed25519 public key from SigningKey'
        }
    }

    if ($UpdatePublicKey) {
        $installerChecks = @(
            @{ Path = 'installer/install.ps1'; Pattern = '\$OfficialPublicKey\s*=\s*''([a-f0-9]{64})''' },
            @{ Path = 'installer/install.sh';  Pattern = 'OFFICIAL_PUBLIC_KEY="([a-f0-9]{64})"' },
            @{ Path = 'installer/bin/cli.mjs'; Pattern = 'OFFICIAL_PUBLIC_KEY\s*=\s*[\r\n\s]*''([a-f0-9]{64})''' }
        )
        foreach ($check in $installerChecks) {
            $fullPath = Join-Path $PSScriptRoot $check.Path
            if (-not (Test-Path -LiteralPath $fullPath)) {
                throw "Missing installer file for public key verification: $($check.Path)"
            }
            $content = [IO.File]::ReadAllText($fullPath, [Text.Encoding]::UTF8)
            $m = [regex]::Match($content, $check.Pattern)
            if (-not $m.Success) {
                throw "Embedded Ed25519 public key not found in $($check.Path)"
            }
            $embeddedKey = $m.Groups[1].Value.ToLowerInvariant()
            if ($embeddedKey -ne $UpdatePublicKey.ToLowerInvariant()) {
                throw "Public key mismatch in $($check.Path): embedded=$embeddedKey, expected=$UpdatePublicKey"
            }
        }
        Write-Output "Verified embedded Ed25519 public key ($UpdatePublicKey) across all 3 installers."
    }

    $flags = "-s -w -X main.version=$ver"
    if ($UpdatePublicKey) { $flags += " -X main.releasePublicKey=$UpdatePublicKey" }

    $ghBase = "https://github.com/RprPayador/agy-family-usage/releases/download/v$ver"
    $sumLines = @()
    $platformMeta = [ordered]@{}
    $winMeta = $null

    foreach ($platformId in $Platforms) {
        $parts = $platformId.Split('-')
        if ($parts.Length -ne 2) { throw "Invalid platform ID: $platformId" }
        $goos = $parts[0]
        $goarch = $parts[1]
        $isWindows = ($goos -eq 'windows')
        $binName = if ($isWindows) { 'agy-usage.exe' } else { 'agy-usage' }
        $zipName = if ($isWindows) { "agy-usage-$ver.zip" } else { "agy-usage-$ver-$platformId.zip" }
        $stageName = if ($isWindows) { 'agy-usage' } else { "agy-usage-$platformId" }
        $stage = Join-Path $destination $stageName
        if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
        [IO.Directory]::CreateDirectory($stage) | Out-Null

        $env:GOOS = $goos
        $env:GOARCH = $goarch
        $env:CGO_ENABLED = '0'
        $env:GOWORK = 'off'

        $exeOut = Join-Path $stage $binName
        go build -mod=readonly -buildvcs=false -trimpath -ldflags $flags -o $exeOut .
        if ($LASTEXITCODE) { throw "Go build failed for $platformId" }

        # NOTE: panel.html and prices.json are //go:embed inside the binary;
        # do NOT ship an editable loose copy of panel.html in the release archive.
        foreach ($relative in 'plugin.json','README.md','LICENSE') {
            if (Test-Path -LiteralPath (Join-Path $PSScriptRoot $relative)) {
                Copy-Item -LiteralPath (Join-Path $PSScriptRoot $relative) -Destination (Join-Path $stage $relative)
            }
        }
        if ($isWindows) {
            foreach ($relative in 'hooks.json','mcp_config.json') {
                Copy-Item -LiteralPath (Join-Path $PSScriptRoot $relative) -Destination (Join-Path $stage $relative)
            }
        } else {
            Write-MacConfigs -StageDir $stage
        }

        if ($SigningKey) {
            $manifestOut = Join-Path $stage 'manifest.json'
            $env:GOOS = $previous['GOOS']
            $env:GOARCH = $previous['GOARCH']
            go run ./cmd/agy-release manifest --schema $ManifestSchema $SigningKey agy $ver $stage $manifestOut $platformId
            if ($LASTEXITCODE) { throw "Manifest signing failed for $platformId" }

            $descName = if ($isWindows) { "$ver.json" } else { "$ver-$platformId.json" }
            $binReleaseName = if ($isWindows) { "$ver.exe" } else { "$ver-$platformId" }
            $descOut = Join-Path $destination $descName
            if (Test-Path -LiteralPath $descOut) { Remove-Item -LiteralPath $descOut -Force }
            go run ./cmd/agy-release sign $SigningKey agy $ver $exeOut $descOut $platformId
            if ($LASTEXITCODE) { throw "Release descriptor signing failed for $platformId" }

            Copy-Item -LiteralPath $exeOut -Destination (Join-Path $destination $binReleaseName) -Force
        }

        $zip = Join-Path $destination $zipName
        if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
        if ($isWindows) {
            Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip
        } else {
            New-PosixZip -StageDir $stage -ZipPath $zip -ExecutableName $binName
        }

        $zipHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash.ToLowerInvariant()
        $zipSize = (Get-Item -LiteralPath $zip).Length
        $sumLines += "$zipHash  $zipName"

        $entry = [ordered]@{
            platform = $(if ($isWindows) { 'win32' } else { $goos })
            arch     = $(if ($goarch -eq 'amd64') { 'x64' } else { $goarch })
            filename = $zipName
            size     = $zipSize
            sha256   = $zipHash
            url      = "$ghBase/$zipName"
        }
        $platformMeta[$platformId] = $entry
        if ($isWindows -and $goarch -eq 'amd64') {
            $winMeta = $entry
        }
        Write-Output "Built $platformId -> $zip ($zipSize bytes, sha256=$zipHash)"
    }

    Set-Content -LiteralPath (Join-Path $destination 'SHA256SUMS.txt') -Value ($sumLines -join "`n") -Encoding ascii

    $primary = if ($winMeta) { $winMeta } else { $platformMeta[$Platforms[0]] }
    $latest = [ordered]@{
        name      = 'agy-usage'
        version   = $ver
        platform  = $primary.platform
        arch      = $primary.arch
        filename  = $primary.filename
        size      = $primary.size
        sha256    = $primary.sha256
        urls      = [ordered]@{
            github    = $primary.url
            checksums = "$ghBase/SHA256SUMS.txt"
            ps1       = "$ghBase/install.ps1"
            sh        = "$ghBase/install.sh"
            mjs       = "$ghBase/install.mjs"
        }
        platforms = $platformMeta
    }
    $latest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $destination 'latest.json') -Encoding utf8
}
finally {
    Pop-Location
    foreach ($key in $previous.Keys) {
        [Environment]::SetEnvironmentVariable($key, $previous[$key])
    }
}
