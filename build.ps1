param(
    [string]$Output = (Join-Path $PSScriptRoot 'dist'),
    [ValidatePattern('^$|^[a-f0-9]{64}$')][string]$UpdatePublicKey = '',
    [string]$SigningKey = ''
)
$ErrorActionPreference = 'Stop'
$destination = [IO.Path]::GetFullPath($Output)
$stage = Join-Path $destination 'agy-usage'
$previous = @{}
foreach ($key in 'GOOS','GOARCH','CGO_ENABLED','GOWORK') {
    $previous[$key] = [Environment]::GetEnvironmentVariable($key)
}
Push-Location -LiteralPath $PSScriptRoot
try {
    if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
    [IO.Directory]::CreateDirectory($stage) | Out-Null
    $env:GOOS = 'windows'
    $env:GOARCH = 'amd64'
    $env:CGO_ENABLED = '0'
    $env:GOWORK = 'off'
    $manifest = Get-Content -LiteralPath 'plugin.json' -Raw -Encoding UTF8 | ConvertFrom-Json
    $ver = $manifest.version

    if ($SigningKey -and -not $UpdatePublicKey) {
        $UpdatePublicKey = (go run ./cmd/agy-release public $SigningKey).Trim()
        if ($LASTEXITCODE -or -not ($UpdatePublicKey -match '^[a-f0-9]{64}$')) {
            throw 'Failed to derive Ed25519 public key from SigningKey'
        }
    }

    $flags = "-s -w -X main.version=$ver"
    if ($UpdatePublicKey) { $flags += " -X main.releasePublicKey=$UpdatePublicKey" }
    $exeOut = Join-Path $stage 'agy-usage.exe'
    go build -mod=readonly -buildvcs=false -trimpath -ldflags $flags -o $exeOut .
    if ($LASTEXITCODE) { throw 'Go build failed' }

    # NOTE: panel.html and prices.json are //go:embed inside agy-usage.exe;
    # do NOT ship an editable loose copy of panel.html in the release archive.
    foreach ($relative in 'plugin.json','hooks.json','mcp_config.json','README.md','LICENSE') {
        if (Test-Path -LiteralPath (Join-Path $PSScriptRoot $relative)) {
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot $relative) -Destination (Join-Path $stage $relative)
        }
    }

    if ($SigningKey) {
        $manifestOut = Join-Path $stage 'manifest.json'
        go run ./cmd/agy-release manifest $SigningKey agy $ver $stage $manifestOut
        if ($LASTEXITCODE) { throw 'Manifest signing failed' }

        $descOut = Join-Path $destination "$ver.json"
        if (Test-Path -LiteralPath $descOut) { Remove-Item -LiteralPath $descOut -Force }
        go run ./cmd/agy-release sign $SigningKey agy $ver $exeOut $descOut
        if ($LASTEXITCODE) { throw 'Release descriptor signing failed' }

        Copy-Item -LiteralPath $exeOut -Destination (Join-Path $destination "$ver.exe") -Force
    }

    $zip = Join-Path $destination "agy-usage-$ver.zip"
    if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip

    $zipHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash.ToLowerInvariant()
    $zipSize = (Get-Item -LiteralPath $zip).Length
    Set-Content -LiteralPath (Join-Path $destination 'SHA256SUMS.txt') -Value "$zipHash  agy-usage-$ver.zip" -Encoding ascii

    $ghBase = "https://github.com/RprPayador/agy-family-usage/releases/download/v$ver"
    $latest = [ordered]@{
        name     = 'agy-usage'
        version  = $ver
        platform = 'win32'
        arch     = 'x64'
        filename = "agy-usage-$ver.zip"
        size     = $zipSize
        sha256   = $zipHash
        urls     = [ordered]@{
            github    = "$ghBase/agy-usage-$ver.zip"
            checksums = "$ghBase/SHA256SUMS.txt"
            ps1       = "$ghBase/install.ps1"
            mjs       = "$ghBase/install.mjs"
        }
    }
    $latest | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $destination 'latest.json') -Encoding utf8

    Write-Output "Built $zip ($zipSize bytes, sha256=$zipHash)"
}
finally {
    Pop-Location
    foreach ($key in $previous.Keys) {
        [Environment]::SetEnvironmentVariable($key, $previous[$key])
    }
}
