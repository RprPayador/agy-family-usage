[CmdletBinding(PositionalBinding = $false)]
param(
    [string]$Invite = $env:AGY_USAGE_INVITE,
    [string]$Source = $(if ($env:AGY_USAGE_SOURCE) { $env:AGY_USAGE_SOURCE } else { 'auto' }),
    [string]$Version = $(if ($env:AGY_USAGE_VERSION) { $env:AGY_USAGE_VERSION } else { '0.4.20' }),
    [string]$Mirror = $(if ($env:AGY_USAGE_MIRROR_URL) { $env:AGY_USAGE_MIRROR_URL } else { '' }),
    [string]$Dir = $env:AGY_USAGE_DIR,
    [string]$Scope = 'cli,desktop',
    [switch]$NoJoin,
    [switch]$NoHistory,
    [switch]$DryRun,
    [switch]$Help,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$RemainingArgs
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$InstallerVersion = '0.4.20'
$GitHubReleaseBase = 'https://github.com/RprPayador/agy-family-usage/releases/download'
$MaxZipEntries = 64
$MaxZipEntryBytes = 50L * 1024L * 1024L
$MaxZipTotalBytes = 100L * 1024L * 1024L
$KnownReleases = @{
    '0.4.20' = @{
        Sha256 = '4372e67783ac1c83df6519c6b88669f35211101a0c09f17fb780b179c7eb7abe'
        Size   = 4933239L
    }
    '0.4.19' = @{
        Sha256 = 'e1b495c7eccf67dddde07818ba5fbac8eb3adfe687402d432f3551ca86304b2d'
        Size   = 4921975L
    }
    '0.4.18' = @{
        Sha256 = 'a0d137a093a57ca7b2319a214a3d4b32284bf9cfed2b3fd265d039158f42f92b'
        Size   = 4920839L
    }
    '0.4.17' = @{
        Sha256 = '31d2e1eca00327fd80ef50f940b8423bd352dd1ea36f3ac30d2908e0acf7757d'
        Size   = 4856744L
    }
    '0.4.16' = @{
        Sha256 = '3091ef53f4e2386f5189844b1e59eeef3d48b1960ad0c2f78e9b485622c15c59'
        Size   = 4856832L
    }
    '0.4.15' = @{
        Sha256 = '4cb8bbe4daf4dd319f19f5d36768fe487d302f4eca8be2391ce345f2910c6841'
        Size   = 4851941L
    }
    '0.4.14' = @{
        Sha256 = '32bb6f915f5149cefde40336da3dae4392e8d2cd19dcc0fe3a098bb12d537d24'
        Size   = 4851964L
    }
    '0.4.13' = @{
        Sha256 = 'b36d21c1498bf86114cc680cba7e226657332acd02c53d62e5ccf77b898986e4'
        Size   = 4851847L
    }
    '0.4.12' = @{
        Sha256 = '80176c409063125c40c8f34dc37594c189781c8a4c6a64b875a071e4b1b678d5'
        Size   = 4848849L
    }
    '0.4.11' = @{
        Sha256 = '3d76140fb6a3fae3f314843367781fb4907d4fe56b7dcfaf870568ed8b32ed4e'
        Size   = 4846692L
    }
    '0.4.10' = @{
        Sha256 = 'fb4d7260bba7eea718896bde1a5b6d105fa5aee8e43884c0a5ddf1a4f90629d7'
        Size   = 4834633L
    }
    '0.4.9' = @{
        Sha256 = '8b89ca78851650a598f8cf039a7092061a673a9b2b3244ba5023c8dbf30bb682'
        Size   = 4820042L
    }
    '0.4.8' = @{
        Sha256 = '632b15cbef23a4fbc15496f3362a38f13a9e1fd862c849782b64a485818b8d1f'
        Size   = 4815351L
    }
    '0.4.7' = @{
        Sha256 = '448f7f50e0b573a73acbbb34dd1f3a0308de8ceb7316bb2c0002d0d4cd35ec98'
        Size   = 4805018L
    }
    '0.4.6' = @{
        Sha256 = 'cc4d5d3444c9c76d16d66c4ae85dd9542a180c885b39dad59b25053385c9e27c'
        Size   = 4805024L
    }
}

if ($env:AGY_USAGE_NO_JOIN -eq '1') { $NoJoin = $true }
if ($env:AGY_USAGE_DRY_RUN -eq '1') { $DryRun = $true }

# Support GNU-style flags (--invite, --source, --version, --mirror, --no-join, --dir, --dry-run)
if ($RemainingArgs -and $RemainingArgs.Count -gt 0) {
    for ($idxArg = 0; $idxArg -lt $RemainingArgs.Count; $idxArg++) {
        $arg = $RemainingArgs[$idxArg]
        if ($arg -eq '--help' -or $arg -eq '-h') { $Help = $true; continue }
        if ($arg -eq '--no-join') { $NoJoin = $true; continue }
        if ($arg -eq '--no-history') { $NoHistory = $true; continue }
        if ($arg -eq '--dry-run') { $DryRun = $true; continue }

        $flag = $arg
        $val = $null
        $eqIdx = $arg.IndexOf('=')
        if ($eqIdx -gt 0) {
            $flag = $arg.Substring(0, $eqIdx)
            $val = $arg.Substring($eqIdx + 1)
        }

        if ($flag -in @('--invite', '--source', '--version', '--mirror', '--dir', '--scope')) {
            if ($null -eq $val) {
                if ($idxArg + 1 -ge $RemainingArgs.Count) {
                    throw "参数 $flag 缺少取值"
                }
                $idxArg++
                $val = $RemainingArgs[$idxArg]
            }
            $val = $val.Trim()
            switch ($flag) {
                '--invite'  { $Invite  = $val }
                '--source'  { $Source  = $val }
                '--version' { $Version = $val }
                '--mirror'  { $Mirror  = $val }
                '--dir'     { $Dir     = $val }
                '--scope'   { $Scope   = $val }
            }
        } else {
            throw "未知参数: $arg（使用 -Help 或 --help 查看用法）"
        }
    }
}

function Show-Usage {
    Write-Output @"
agy-usage Windows 一键安装脚本 v$InstallerVersion

用法:
  irm https://github.com/RprPayador/agy-family-usage/releases/latest/download/install.ps1 | iex
  powershell -ExecutionPolicy Bypass -File .\install.ps1 [参数]

参数（同时支持 -Name 与 --name 写法）:
  -Invite / --invite "<邀请串>"   安装后自动调用 agy-usage.exe join 加入家庭组
  -Source / --source <auto|github|mirror>
                                  下载源策略，默认 auto（默认 GitHub Release；若配置了 -Mirror 则优先镜像并自动回退 GitHub）
  -Version / --version <版本号>   插件版本，默认 0.4.20
  -Mirror / --mirror <URL>        可选自定义镜像基地址（或设置环境变量 AGY_USAGE_MIRROR_URL）
  -Dir / --dir <目标目录>         解压目录，默认 %LOCALAPPDATA%\agy-usage-plugin\agy-usage
  -Scope / --scope <范围>         上报范围，默认 cli,desktop
  -NoHistory / --no-history       关闭 7 天历史回填（默认开启）
  -NoJoin / --no-join             仅安装插件，不执行 join
  -DryRun / --dry-run             仅测试下载、SHA-256 校验与环境检测，不修改本机插件与授权
  -Help / --help                  显示帮助信息

带参数远程一键执行示例:
  & ([scriptblock]::Create((irm https://github.com/RprPayador/agy-family-usage/releases/latest/download/install.ps1))) -Invite "https://server/#<邀请码>"
"@
}

if ($Help) {
    Show-Usage
    return
}

# Platform check: Windows x64 only
$isWin = ($env:OS -eq 'Windows_NT')
$is64 = [Environment]::Is64BitOperatingSystem
$arch = $env:PROCESSOR_ARCHITECTURE
if (-not $isWin -or -not $is64 -or ($arch -and $arch -ne 'AMD64' -and $env:PROCESSOR_ARCHITEW6432 -ne 'AMD64')) {
    Write-Error "[不支持的平台] agy-usage 插件目前仅支持 Windows x64。"
    exit 1
}

$Source = $Source.ToLowerInvariant()
if ($Source -eq 'vps') { $Source = 'mirror' }
if ($Source -notin @('auto', 'github', 'mirror')) {
    Write-Error "[参数错误] 无效的 Source 值: $Source（仅支持 auto | github | mirror）"
    exit 2
}
if ($Version -notmatch '^\d+\.\d+\.\d+$') {
    Write-Error "[参数错误] 无效的版本号格式: $Version（应为如 0.4.20）"
    exit 2
}
$Mirror = if ($Mirror) { $Mirror.Trim().TrimEnd('/') } else { '' }
if ($Source -eq 'mirror' -and -not $Mirror) {
    Write-Error "[参数错误] 使用 -Source mirror 时必须同时指定 -Mirror <URL> 或环境变量 AGY_USAGE_MIRROR_URL。"
    exit 2
}

if (-not $Dir) {
    $Dir = Join-Path $env:LOCALAPPDATA 'agy-usage-plugin\agy-usage'
}
$TargetDir = [IO.Path]::GetFullPath($Dir)
$FileName = "agy-usage-$Version.zip"

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
    # Ignore on newer .NET runtimes where TLS 1.2/1.3 is negotiated by default.
}

function Get-DownloadCandidates {
    $githubItem = [PSCustomObject]@{
        Id      = 'github'
        Label   = 'GitHub Release'
        ZipUrl  = "$GitHubReleaseBase/v$Version/$FileName"
        SumsUrl = "$GitHubReleaseBase/v$Version/SHA256SUMS.txt"
    }
    $mirrorItem = $null
    if ($Mirror) {
        $mirrorItem = [PSCustomObject]@{
            Id      = 'mirror'
            Label   = '自定义镜像源'
            ZipUrl  = "$Mirror/$FileName"
            SumsUrl = "$Mirror/SHA256SUMS.txt"
        }
    }
    switch ($Source) {
        'mirror' { return @($mirrorItem) }
        'github' { return @($githubItem) }
        default  {
            if ($null -ne $mirrorItem) {
                return @($mirrorItem, $githubItem)
            }
            return @($githubItem)
        }
    }
}

function Get-ExpectedChecksum {
    param([Parameter(Mandatory = $true)]$Candidate)
    if ($KnownReleases.ContainsKey($Version)) {
        $pinned = $KnownReleases[$Version]
        if ($pinned.Sha256 -match '^[a-fA-F0-9]{64}$') {
            return $pinned
        }
    }
    try {
        $resp = Invoke-WebRequest -Uri $Candidate.SumsUrl -UseBasicParsing -TimeoutSec 15 -Headers @{ 'User-Agent' = "agy-usage-installer/$InstallerVersion" }
        foreach ($line in ($resp.Content -split "`r?`n")) {
            $trimmed = $line.Trim()
            if ($trimmed -match '^([a-fA-F0-9]{64})\s+\*?(.+)$') {
                if ([IO.Path]::GetFileName($Matches[2].Trim()) -eq $FileName) {
                    return @{ Sha256 = $Matches[1].ToLowerInvariant(); Size = $null }
                }
            }
        }
    } catch {
        # Fall through to strict refusal.
    }
    throw "未找到版本 $Version 的受信任 SHA-256 校验值（已拒绝安装未校验包）"
}

function Test-TrustedAgyExe {
    param(
        [string]$Path,
        [string]$CwdNorm,
        [bool]$AllowCwd = $false
    )
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    if (-not [IO.Path]::IsPathRooted($Path)) { return $false }
    try {
        $full = [IO.Path]::GetFullPath($Path)
    } catch {
        return $false
    }
    if ([IO.Path]::GetExtension($full) -ine '.exe') { return $false }
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { return $false }
    if (-not $AllowCwd) {
        $parent = [IO.Path]::GetDirectoryName($full)
        if ($parent) {
            $parentNorm = $parent.TrimEnd('\', '/')
            if ($parentNorm -ieq $CwdNorm) { return $false }
        }
    }
    return $true
}

function Find-AgyExe {
    $cwdNorm = [IO.Path]::GetFullPath((Get-Location).Path).TrimEnd('\', '/')
    $candidates = @(
        (Join-Path $env:LOCALAPPDATA 'agy\bin\agy.exe'),
        (Join-Path $env:USERPROFILE '.local\bin\agy.exe')
    )
    foreach ($c in $candidates) {
        if (Test-TrustedAgyExe -Path $c -CwdNorm $cwdNorm -AllowCwd $true) {
            return [IO.Path]::GetFullPath($c)
        }
    }

    $cmds = @(Get-Command agy -CommandType Application -All -ErrorAction SilentlyContinue)
    foreach ($cmd in $cmds) {
        if ($cmd -and $cmd.Source -and (Test-TrustedAgyExe -Path $cmd.Source -CwdNorm $cwdNorm -AllowCwd $false)) {
            return [IO.Path]::GetFullPath($cmd.Source)
        }
    }

    if ($env:PATH) {
        foreach ($rawDir in ($env:PATH -split ';')) {
            $dir = $rawDir.Trim().Trim('"')
            if ([string]::IsNullOrWhiteSpace($dir) -or $dir -eq '.' -or -not [IO.Path]::IsPathRooted($dir)) {
                continue
            }
            try {
                $dirFull = [IO.Path]::GetFullPath($dir).TrimEnd('\', '/')
            } catch {
                continue
            }
            if ($dirFull -ieq $cwdNorm) { continue }
            $cand = Join-Path $dirFull 'agy.exe'
            if (Test-TrustedAgyExe -Path $cand -CwdNorm $cwdNorm -AllowCwd $false) {
                return [IO.Path]::GetFullPath($cand)
            }
        }
    }
    return $null
}

function Assert-SafeTargetDir {
    param([Parameter(Mandatory = $true)][string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path)) {
        throw '[安全护栏] 目标目录为空，已拒绝操作。'
    }
    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\', '/')
    if ($full -match '^[A-Za-z]:\\?$' -or $full -match '^\\\\[^\\]+\\[^\\]+$') {
        throw "[安全护栏] 拒绝操作高危目标目录: $full。请通过 -Dir 指定专用的插件子目录。"
    }

    $sysDrive = if ($env:SystemDrive) { $env:SystemDrive } else { 'C:' }
    $forbiddenRaw = @(
        $env:USERPROFILE,
        $env:LOCALAPPDATA,
        $env:APPDATA,
        $env:WINDIR,
        $env:SystemRoot,
        $env:ProgramFiles,
        ${env:ProgramFiles(x86)},
        $env:ProgramW6432,
        $env:ProgramData,
        $env:TEMP,
        $env:TMP,
        (Join-Path $sysDrive 'Users'),
        (Join-Path $sysDrive 'Windows'),
        (Join-Path $sysDrive 'Program Files'),
        (Join-Path $sysDrive 'Program Files (x86)')
    )
    foreach ($f in $forbiddenRaw) {
        if (-not [string]::IsNullOrWhiteSpace($f)) {
            $fNorm = [IO.Path]::GetFullPath($f).TrimEnd('\', '/')
            if ($full -ieq $fNorm) {
                throw "[安全护栏] 拒绝操作高危目标目录: $full。请通过 -Dir 指定专用的插件子目录。"
            }
        }
    }

    # Check target itself and existing ancestors for symlinks / junctions (ReparsePoint)
    $root = [IO.Path]::GetPathRoot($full)
    $rel = $full.Substring($root.Length).Trim('\', '/')
    $cur = $root.TrimEnd('\', '/')
    if ($cur -match '^[A-Za-z]:$') { $cur = $cur + '\' }
    foreach ($part in ($rel -split '[\\/]+')) {
        if ([string]::IsNullOrWhiteSpace($part)) { continue }
        $cur = Join-Path $cur $part
        if (Test-Path -LiteralPath $cur) {
            $attrs = [IO.File]::GetAttributes($cur)
            if (($attrs -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "[安全护栏] 拒绝删除或覆盖符号链接或联接点路径: $cur。请通过 -Dir 指定真实目录。"
            }
        } else {
            break
        }
    }

    if (Test-Path -LiteralPath $full) {
        if (-not (Test-Path -LiteralPath $full -PathType Container)) {
            throw "[安全护栏] 目标路径不是目录，已拒绝覆盖: $full"
        }
        $existing = @(Get-ChildItem -LiteralPath $full -Force -ErrorAction Stop)
        if ($existing.Count -gt 0) {
            $pluginJson = Join-Path $full 'plugin.json'
            $hasPluginJson = $false
            if (Test-Path -LiteralPath $pluginJson -PathType Leaf) {
                $pjAttrs = [IO.File]::GetAttributes($pluginJson)
                if (($pjAttrs -band [IO.FileAttributes]::ReparsePoint) -eq 0) {
                    $hasPluginJson = $true
                }
            }
            if (-not $hasPluginJson) {
                throw "[安全护栏] 目标目录非空且不包含 plugin.json（不是既有 agy-usage 插件目录），已拒绝删除: $full。请更换为空目录或专用插件子目录。"
            }
        }
    }
}

function Expand-ZipSafely {
    param(
        [Parameter(Mandatory = $true)][string]$ZipPath,
        [Parameter(Mandatory = $true)][string]$StageDir
    )

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Directory]::CreateDirectory($StageDir) | Out-Null
    $stageFull = [IO.Path]::GetFullPath($StageDir).TrimEnd('\', '/')
    $stagePrefix = $stageFull + [IO.Path]::DirectorySeparatorChar

    $archive = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        if ($archive.Entries.Count -eq 0) {
            throw '[安全护栏] 压缩包为空，已拒绝解压'
        }
        if ($archive.Entries.Count -gt $MaxZipEntries) {
            throw "[安全护栏] 压缩包条目数 ($($archive.Entries.Count)) 超过上限 ($MaxZipEntries)，已拒绝解压"
        }
        [long]$totalBytes = 0
        $buffer = New-Object byte[] 65536
        foreach ($entry in $archive.Entries) {
            $rawName = $entry.FullName
            if ([string]::IsNullOrEmpty($rawName) -or $rawName.IndexOf([char]0) -ge 0) {
                throw '[安全护栏] 压缩包包含非法条目路径，已拒绝解压'
            }
            if ($rawName.StartsWith('/') -or $rawName.StartsWith('\') -or $rawName -match '^[A-Za-z]:') {
                throw "[安全护栏] 压缩包包含绝对路径或盘符路径条目，已拒绝解压: $rawName"
            }
            $unixType = (($entry.ExternalAttributes -shr 16) -band 0xF000)
            if ($unixType -eq 0xA000) {
                throw "[安全护栏] 压缩包包含符号链接条目，已拒绝解压: $rawName"
            }
            if (($entry.ExternalAttributes -band 0x400) -ne 0) {
                throw "[安全护栏] 压缩包包含重解析点条目，已拒绝解压: $rawName"
            }
            $rel = $rawName -replace '/', '\'
            foreach ($seg in ($rel -split '\\')) {
                if ($seg -eq '..') {
                    throw "[安全护栏] 压缩包包含路径穿越条目，已拒绝解压: $rawName"
                }
            }
            $destPath = [IO.Path]::GetFullPath((Join-Path $stageFull $rel))
            if (-not $destPath.StartsWith($stagePrefix, [StringComparison]::OrdinalIgnoreCase)) {
                throw "[安全护栏] 压缩包条目路径越界，已拒绝解压: $rawName"
            }
            if ($rawName.EndsWith('/') -or $rawName.EndsWith('\')) {
                [IO.Directory]::CreateDirectory($destPath) | Out-Null
                continue
            }
            if ($entry.Length -gt $MaxZipEntryBytes) {
                throw "[安全护栏] 压缩包单文件大小 ($($entry.Length) 字节) 超过上限 ($MaxZipEntryBytes 字节): $rawName"
            }
            $parent = Split-Path -Parent $destPath
            if ($parent) {
                [IO.Directory]::CreateDirectory($parent) | Out-Null
            }
            $inStream = $entry.Open()
            $outStream = [IO.File]::Open($destPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
            try {
                [long]$entryBytes = 0
                while (($read = $inStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                    $entryBytes += $read
                    $totalBytes += $read
                    if ($entryBytes -gt $MaxZipEntryBytes) {
                        throw "[安全护栏] 压缩包单文件实际解压大小超过上限 ($MaxZipEntryBytes 字节): $rawName"
                    }
                    if ($totalBytes -gt $MaxZipTotalBytes) {
                        throw "[安全护栏] 压缩包总解压大小超过上限 ($MaxZipTotalBytes 字节)"
                    }
                    $outStream.Write($buffer, 0, $read)
                }
            } finally {
                $outStream.Dispose()
                $inStream.Dispose()
            }
        }
    } finally {
        $archive.Dispose()
    }
}

function Format-Win32Arg {
    param(
        [Parameter(Mandatory = $true)][string]$Value
    )
    $escaped = [regex]::Replace($Value, '(\\*)"', '$1$1\"')
    $escaped = [regex]::Replace($escaped, '(\\+)$', '$1$1')
    return '"' + $escaped + '"'
}

function Test-SupportsInviteStdin {
    param(
        [Parameter(Mandatory = $true)][string]$ExePath
    )

    foreach ($probeArgs in @('--help', 'join --help')) {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $ExePath
        $psi.Arguments = $probeArgs
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true

        $proc = New-Object System.Diagnostics.Process
        $proc.StartInfo = $psi
        try {
            if (-not $proc.Start()) {
                continue
            }
            $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
            $stderrTask = $proc.StandardError.ReadToEndAsync()
            if (-not $proc.WaitForExit(5000)) {
                try { $proc.Kill() } catch {}
                continue
            }
            $outText = $stdoutTask.GetAwaiter().GetResult()
            $errText = $stderrTask.GetAwaiter().GetResult()
            if (("$outText`n$errText") -match '--invite-stdin') {
                return $true
            }
        } catch {
            continue
        } finally {
            $proc.Dispose()
        }
    }
    return $false
}

function Invoke-JoinWithStdin {
    param(
        [Parameter(Mandatory = $true)][string]$ExePath,
        [Parameter(Mandatory = $true)][string]$ScopeValue,
        [Parameter(Mandatory = $true)][bool]$DisableHistory,
        [Parameter(Mandatory = $true)][string]$InviteText
    )

    $argLine = "join --invite-stdin --scope $(Format-Win32Arg -Value $ScopeValue)"
    if ($DisableHistory) {
        $argLine += ' --history=false'
    }

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $ExePath
    $psi.Arguments = $argLine
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    try {
        [void]$proc.Start()
        $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
        $stderrTask = $proc.StandardError.ReadToEndAsync()
        $proc.StandardInput.WriteLine($InviteText)
        $proc.StandardInput.Close()
        $proc.WaitForExit()
        $outText = $stdoutTask.GetAwaiter().GetResult()
        $errText = $stderrTask.GetAwaiter().GetResult()
        $combined = @($outText, $errText) | Where-Object { -not [string]::IsNullOrEmpty($_) }
        return [PSCustomObject]@{
            ExitCode = $proc.ExitCode
            Output   = ($combined -join "`n")
        }
    } finally {
        $proc.Dispose()
    }
}

function Invoke-JoinCommand {
    param(
        [Parameter(Mandatory = $true)][string]$ExePath,
        [Parameter(Mandatory = $true)][string]$ScopeValue,
        [Parameter(Mandatory = $true)][bool]$DisableHistory,
        [Parameter(Mandatory = $true)][string]$InviteText
    )

    if (Test-SupportsInviteStdin -ExePath $ExePath) {
        return Invoke-JoinWithStdin -ExePath $ExePath -ScopeValue $ScopeValue -DisableHistory $DisableHistory -InviteText $InviteText
    }

    $argLine = "join --invite $(Format-Win32Arg -Value $InviteText) --scope $(Format-Win32Arg -Value $ScopeValue)"
    if ($DisableHistory) {
        $argLine += ' --history=false'
    }

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $ExePath
    $psi.Arguments = $argLine
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    try {
        [void]$proc.Start()
        $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
        $stderrTask = $proc.StandardError.ReadToEndAsync()
        $proc.WaitForExit()
        $outText = $stdoutTask.GetAwaiter().GetResult()
        $errText = $stderrTask.GetAwaiter().GetResult()
        $combined = @($outText, $errText) | Where-Object { -not [string]::IsNullOrEmpty($_) }
        return [PSCustomObject]@{
            ExitCode = $proc.ExitCode
            Output   = ($combined -join "`n")
        }
    } finally {
        $proc.Dispose()
    }
}

function Get-JoinStateMessage {
    param([string]$State)
    switch ($State) {
        'sent'      { return '已加入家庭组并完成首次上报' }
        'offline'   { return '已加入家庭组，当前网络暂不可达，已进入离线队列自动重试' }
        'evidence'  { return '已加入家庭组（暂无新的可核验调用，正常使用 AGY 后将自动上报）' }
        'quota'                { return '已加入家庭组（暂未读到周配额，请确认 agy login 状态正常）' }
        'quota:no_exe'         { return '已加入家庭组（未找到 agy.exe，请确认已安装 Antigravity CLI）' }
        'quota:timeout'        { return '已加入家庭组（读取本机周配额超时，请检查代理/TUN 或 HTTP_PROXY/HTTPS_PROXY 设置）' }
        'quota:exec_err'       { return '已加入家庭组（执行 agy usage 失败，请检查代理/TUN 及 agy login 状态）' }
        'quota:parse_err'      { return '已加入家庭组（本机 agy usage 返回格式异常，请检查 CLI 版本与登录状态）' }
        'quota:email_mismatch' { return '已加入家庭组（本机 agy usage 账号与家庭授权不一致，请切换对应 Google 账号）' }
        'quota:no_reset'       { return '已加入家庭组（本机与服务端均暂无已激活的周额度周期，开始使用模型后将自动恢复同步）' }
        'identity'  { return '当前 AGY 登录账号与邀请/授权不符，未上传，请先核对登录账号' }
        'integrity' { return '客户端完整性校验未通过，请重新安装官方签名版本（https://github.com/RprPayador/agy-family-usage）' }
        'denied'    { return '服务端拒绝或已撤销授权，请联系管理员确认邀请有效' }
        'expired'   { return '邀请或授权已过期，请联系管理员重新生成邀请' }
        'invite'    { return '邀请格式无效，请检查是否粘贴了完整的 "<地址>#<邀请码>"' }
        default     { return "状态: $State" }
    }
}

$modeTag = if ($DryRun) { ' [DRY-RUN 预演模式]' } else { '' }
Write-Output "=== agy-usage $Version 安装程序$modeTag ==="
Write-Output "目标解压目录: $TargetDir"
Write-Output "下载源策略:   $Source"

$TempRoot = Join-Path ([IO.Path]::GetTempPath()) ("agy-usage-install-" + [Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($TempRoot) | Out-Null
$ZipPath = Join-Path $TempRoot $FileName

try {
    $candidates = Get-DownloadCandidates
    $verified = $null
    $errors = @()

    for ($idx = 0; $idx -lt $candidates.Count; $idx++) {
        $cand = $candidates[$idx]
        Write-Output ""
        Write-Output "[$($idx + 1)/$($candidates.Count)] 尝试从$($cand.Label)下载: $($cand.ZipUrl)"
        try {
            $expected = Get-ExpectedChecksum -Candidate $cand
            $sw = [Diagnostics.Stopwatch]::StartNew()
            Invoke-WebRequest -Uri $cand.ZipUrl -OutFile $ZipPath -UseBasicParsing -TimeoutSec 120 -Headers @{ 'User-Agent' = "agy-usage-installer/$InstallerVersion" }
            $sw.Stop()

            $fileInfo = Get-Item -LiteralPath $ZipPath
            if ($null -ne $expected.Size -and $expected.Size -gt 0 -and $fileInfo.Length -ne $expected.Size) {
                throw "文件大小校验失败: 期望 $($expected.Size) 字节，实际 $($fileInfo.Length) 字节"
            }

            $actualHash = (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actualHash -ne $expected.Sha256) {
                throw "SHA-256 校验失败!`n  期望: $($expected.Sha256)`n  实际: $actualHash"
            }

            $sec = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
            Write-Output "[校验通过] $($fileInfo.Length) 字节，耗时 ${sec}s，SHA-256: $actualHash"
            $verified = [PSCustomObject]@{
                Candidate = $cand
                Sha256    = $actualHash
                Bytes     = $fileInfo.Length
            }
            break
        } catch {
            if (Test-Path -LiteralPath $ZipPath) {
                Remove-Item -LiteralPath $ZipPath -Force -ErrorAction SilentlyContinue
            }
            $msg = $_.Exception.Message
            $errors += "$($cand.Label): $msg"
            Write-Warning "[失败] $($cand.Label): $msg"
            if ($idx + 1 -lt $candidates.Count) {
                Write-Output '正在自动回退到下一个下载源...'
            }
        }
    }

    if ($null -eq $verified) {
        Write-Error "[中止] 所有下载源均失败或未通过 SHA-256 校验，已拒绝安装。`n$($errors -join "`n")"
        exit 1
    }

    $AgyExe = Find-AgyExe

    if ($DryRun) {
        Write-Output ""
        Write-Output "[DRY-RUN] 预演摘要（未对本机插件目录、AGY 配置或授权做任何写入）："
        Write-Output "  - 下载源:       $($verified.Candidate.Label) ($($verified.Candidate.ZipUrl))"
        Write-Output "  - SHA-256 校验: 通过 ($($verified.Sha256))"
        Write-Output "  - 计划解压到:   $TargetDir"
        if ($AgyExe) {
            Write-Output "  - agy.exe 检测: 已找到 ($AgyExe)"
            Write-Output "  - 计划执行安装: `"$AgyExe`" plugin install `"$TargetDir`""
        } else {
            Write-Output "  - agy.exe 检测: 未检测到 agy.exe"
        }
        if ($NoJoin) {
            Write-Output "  - 加入家庭组:   跳过 (-NoJoin)"
        } elseif ($Invite) {
            $histFlag = if ($NoHistory) { ' --history=false' } else { '' }
            Write-Output "  - 加入家庭组:   将执行 agy-usage.exe join --scope $Scope$histFlag（支持 --invite-stdin 时优先经标准输入管道传入，旧版本自动回退至 --invite）"
        } else {
            Write-Output "  - 加入家庭组:   安装后将交互询问邀请串（直接回车跳过）"
        }
        Write-Output ""
        Write-Output "[DRY-RUN 完成] 所有前置检查与下载校验均通过。"
        return
    }

    Assert-SafeTargetDir -Path $TargetDir

    Write-Output ""
    Write-Output "正在解压到 $TargetDir ..."
    $StageDir = Join-Path $TempRoot 'stage'
    Expand-ZipSafely -ZipPath $ZipPath -StageDir $StageDir

    $PayloadDir = $StageDir
    if (-not (Test-Path -LiteralPath (Join-Path $StageDir 'plugin.json'))) {
        $subDirs = @(Get-ChildItem -LiteralPath $StageDir -Directory)
        if ($subDirs.Count -eq 1 -and (Test-Path -LiteralPath (Join-Path $subDirs[0].FullName 'plugin.json'))) {
            $PayloadDir = $subDirs[0].FullName
        }
    }
    if (-not (Test-Path -LiteralPath (Join-Path $PayloadDir 'plugin.json')) -or
        -not (Test-Path -LiteralPath (Join-Path $PayloadDir 'agy-usage.exe')) -or
        -not (Test-Path -LiteralPath (Join-Path $PayloadDir 'manifest.json'))) {
        throw '压缩包内容不完整，缺少 plugin.json、manifest.json 或 agy-usage.exe'
    }

    Assert-SafeTargetDir -Path $TargetDir
    $ParentDir = Split-Path -Parent $TargetDir
    if ($ParentDir) { [IO.Directory]::CreateDirectory($ParentDir) | Out-Null }
    if (Test-Path -LiteralPath $TargetDir) {
        Remove-Item -LiteralPath $TargetDir -Recurse -Force
    }
    [IO.Directory]::CreateDirectory($TargetDir) | Out-Null
    Copy-Item -Path (Join-Path $PayloadDir '*') -Destination $TargetDir -Recurse -Force
    Write-Output '[完成] 插件文件已解压。'

    if (-not $AgyExe) {
        Write-Warning '[提示] 未自动检测到 agy.exe（已查找 %LOCALAPPDATA%\agy\bin\agy.exe 与 PATH）。'
        Write-Output "请先安装 Antigravity CLI，然后手动执行:`n  agy plugin install `"$TargetDir`""
        exit 1
    }

    Write-Output ""
    Write-Output "正在注册插件到 Antigravity ($AgyExe) ..."
    $installOut = & $AgyExe plugin install $TargetDir 2>&1
    if ($LASTEXITCODE -ne 0) {
        Write-Output '检测到已有插件或文件占用，尝试停用后覆盖安装...'
        & $AgyExe plugin disable agy-usage 2>&1 | Out-Null
        $installOut = & $AgyExe plugin install $TargetDir 2>&1
        if ($LASTEXITCODE -ne 0) {
            Write-Error "[安装失败] agy plugin install 执行失败:`n$($installOut -join "`n")`n如果 Antigravity 桌面端正在运行，请先退出桌面端后重试。"
            exit 1
        }
        & $AgyExe plugin enable agy-usage 2>&1 | Out-Null
    }
    Write-Output '[完成] 插件已成功安装到 Antigravity。'
    if ($installOut) {
        Write-Output ($installOut -join "`n")
    }

    if ($NoJoin) {
        Write-Output ""
        Write-Output '已按 -NoJoin 跳过加入步骤。稍后可在 Antigravity 侧栏 Plugins -> 家庭组用量 粘贴邀请串。'
        return
    }

    $finalInvite = if ($Invite) { $Invite.Trim() } else { '' }
    if (-not $finalInvite) {
        try {
            Write-Output ""
            $finalInvite = (Read-Host '请输入管理员提供的完整邀请串（直接回车跳过，稍后可在 AGY 侧栏 Plugins -> 家庭组用量 粘贴）').Trim()
        } catch {
            $finalInvite = ''
        }
    }

    if (-not $finalInvite) {
        Write-Output ""
        Write-Output '已跳过命令行加入。请在 Antigravity 侧栏打开 Plugins -> 家庭组用量 粘贴完整邀请串即可。'
        return
    }

    if ($finalInvite -notlike '*#*') {
        Write-Warning '[警告] 邀请串格式不完整（应包含 "#"，形如 https://...#<token>），已跳过自动加入。'
        Write-Output '请稍后在 Antigravity 侧栏 Plugins -> 家庭组用量 粘贴完整邀请串。'
        exit 1
    }

    $InstalledExe = Join-Path $env:USERPROFILE '.gemini\config\plugins\agy-usage\agy-usage.exe'
    $JoinExe = if (Test-Path -LiteralPath $InstalledExe) { $InstalledExe } else { Join-Path $TargetDir 'agy-usage.exe' }

    $histLabel = if ($NoHistory) { '关闭' } else { '开启' }
    Write-Output ""
    Write-Output "正在执行加入家庭组（上报范围: $Scope，7天历史回填: $histLabel）..."
    $joinResult = Invoke-JoinCommand -ExePath $JoinExe -ScopeValue $Scope -DisableHistory ([bool]$NoHistory) -InviteText $finalInvite
    $joinRaw = $joinResult.Output
    $joinCode = $joinResult.ExitCode

    $parsed = $null
    try {
        $parsed = $joinRaw | ConvertFrom-Json
    } catch {
        $parsed = $null
    }

    if ($joinCode -eq 0) {
        $st = if ($parsed -and $parsed.state) { $parsed.state } else { 'ok' }
        Write-Output "[成功] $(Get-JoinStateMessage -State $st)"
        if ($parsed -and $parsed.next_sync) {
            Write-Output "下次自动同步: $($parsed.next_sync)"
        }
    } else {
        $st = if ($parsed -and $parsed.state) { $parsed.state } else { $joinRaw.Trim() }
        Write-Error "[加入失败] $(Get-JoinStateMessage -State $st)`n请确认本机已登录 AGY（agy login）且邀请未过期，或稍后在 AGY 侧栏 Plugins -> 家庭组用量 重试。"
        exit 1
    }
}
finally {
    if (Test-Path -LiteralPath $TempRoot) {
        Remove-Item -LiteralPath $TempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
