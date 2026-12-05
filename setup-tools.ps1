<#
.SYNOPSIS
    SWAV dynamic-stage tools: download Sysmon and Hayabusa into data/tools/.

.DESCRIPTION
    The behavioral (dynamic) stage runs the sample in Windows Sandbox under Sysmon, then scores the resulting
    event log with Hayabusa's Sigma ruleset (see docs/wsb.md). Both are external tools, fetched here from their
    official sources into data/tools/ (gitignored). The Sysmon config (data/tools/sysmon-config.xml) ships with
    the repo and is left untouched.

      - Sysmon  : https://learn.microsoft.com/sysinternals/downloads/sysmon  (download.sysinternals.com)
      - Hayabusa: https://github.com/Yamato-Security/hayabusa  (latest GitHub release, win-x64)

    No administrator rights needed — this only downloads files. Re-runnable; skips what is already present
    unless -Force is given.

.EXAMPLE
    ./setup-tools.ps1
.EXAMPLE
    ./setup-tools.ps1 -Force
#>
[CmdletBinding()]
param([switch]$Force)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # Invoke-WebRequest is far faster without the progress bar

function Write-Step($msg) { Write-Host "`n==> $msg" -ForegroundColor Cyan }
function Write-Ok($msg)   { Write-Host "[ok] $msg" -ForegroundColor Green }
function Write-Warn2($msg){ Write-Host "[!]  $msg" -ForegroundColor Yellow }

$toolsDir   = Join-Path $PSScriptRoot 'data/tools'
$sysmonDir  = Join-Path $toolsDir 'sysmon'
$hayabusaDir = Join-Path $toolsDir 'hayabusa'
$winpmemDir = Join-Path $toolsDir 'winpmem'
$ua = 'SWAV-setup'   # GitHub requires a User-Agent; keep it generic (no personal info)

New-Item -ItemType Directory -Force -Path $toolsDir, $sysmonDir, $hayabusaDir, $winpmemDir | Out-Null

# ---------------------------------------------------------------------------
# Sysmon
# ---------------------------------------------------------------------------
Write-Step 'Sysmon'
$sysmonExe = Join-Path $sysmonDir 'Sysmon64.exe'
if ((Test-Path $sysmonExe) -and -not $Force) {
    Write-Ok "Sysmon already present ($sysmonExe)"
} else {
    $tmp = Join-Path $env:TEMP "Sysmon-$([guid]::NewGuid().ToString('N')).zip"
    try {
        Write-Host '     Downloading Sysmon.zip from download.sysinternals.com ...'
        Invoke-WebRequest -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $tmp -UserAgent $ua
        Expand-Archive -Path $tmp -DestinationPath $sysmonDir -Force
        if (Test-Path $sysmonExe) { Write-Ok "Sysmon -> $sysmonExe" }
        else { Write-Warn2 "Sysmon.zip extracted but Sysmon64.exe not found under $sysmonDir" }
    } finally {
        if (Test-Path $tmp) { Remove-Item $tmp -Force }
    }
}

# ---------------------------------------------------------------------------
# Hayabusa (latest GitHub release, win-x64)
# ---------------------------------------------------------------------------
Write-Step 'Hayabusa'
$hayabusaExe = Join-Path $hayabusaDir 'hayabusa.exe'
if ((Test-Path $hayabusaExe) -and -not $Force) {
    Write-Ok "Hayabusa already present ($hayabusaExe)"
} else {
    $tmp = Join-Path $env:TEMP "hayabusa-$([guid]::NewGuid().ToString('N')).zip"
    try {
        Write-Host '     Querying the latest Hayabusa release ...'
        $release = Invoke-RestMethod -Uri 'https://api.github.com/repos/Yamato-Security/hayabusa/releases/latest' -UserAgent $ua
        # Prefer the win-x64 build; fall back to any all-platforms Windows zip.
        $asset = $release.assets | Where-Object { $_.name -match 'win-x64\.zip$' } | Select-Object -First 1
        if (-not $asset) { $asset = $release.assets | Where-Object { $_.name -match 'all-platforms\.zip$' } | Select-Object -First 1 }
        if (-not $asset) { throw "No suitable Windows asset found in release $($release.tag_name)." }

        Write-Host "     Downloading $($asset.name) ($($release.tag_name)) ..."
        Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $tmp -UserAgent $ua
        Expand-Archive -Path $tmp -DestinationPath $hayabusaDir -Force

        # The extracted executable is versioned (e.g. hayabusa-3.4.0-win-x64.exe) — normalise to hayabusa.exe.
        $found = Get-ChildItem -Path $hayabusaDir -Recurse -Filter 'hayabusa*.exe' |
                 Where-Object { $_.Name -notmatch 'dbg' } | Select-Object -First 1
        if ($found) {
            Copy-Item $found.FullName $hayabusaExe -Force
            Write-Ok "Hayabusa -> $hayabusaExe"
            $rules = Get-ChildItem -Path $hayabusaDir -Recurse -Directory -Filter 'rules' | Select-Object -First 1
            if ($rules) { Write-Ok "Sigma rules -> $($rules.FullName)" }
            else { Write-Warn2 'Hayabusa extracted but no rules/ folder found — run "hayabusa.exe update-rules" later.' }
        } else {
            Write-Warn2 "Hayabusa zip extracted but no hayabusa*.exe found under $hayabusaDir"
        }
    } finally {
        if (Test-Path $tmp) { Remove-Item $tmp -Force }
    }
}

# ---------------------------------------------------------------------------
# WinPmem (memory acquisition — the guest ships a full RAM image the host analyses with Volatility)
# A single standalone exe: the kernel driver is embedded and self-loaded at run time. Whether that driver loads
# inside Windows Sandbox is the open question the memory stage must validate — see docs/wsb.md.
# ---------------------------------------------------------------------------
Write-Step 'WinPmem'
$winpmemExe = Join-Path $winpmemDir 'winpmem_mini_x64.exe'
if ((Test-Path $winpmemExe) -and -not $Force) {
    Write-Ok "WinPmem already present ($winpmemExe)"
} else {
    try {
        Write-Host '     Querying WinPmem releases (Velocidex) ...'
        # /releases (not /latest): the current win-x64 mini build ships in a pre-release, which /latest omits.
        $releases = Invoke-RestMethod -Uri 'https://api.github.com/repos/Velocidex/WinPmem/releases' -UserAgent $ua
        # Member enumeration flattens .assets across every release; take the newest win-x64 mini build.
        $asset = $releases.assets | Where-Object { $_.name -match 'winpmem_mini_x64.*\.exe$' } | Select-Object -First 1
        if (-not $asset) { throw 'No winpmem_mini_x64 .exe asset found in any WinPmem release.' }

        Write-Host "     Downloading $($asset.name) ..."
        Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $winpmemExe -UserAgent $ua
        if (Test-Path $winpmemExe) { Write-Ok "WinPmem -> $winpmemExe" }
        else { Write-Warn2 "WinPmem download reported success but $winpmemExe is missing." }
    } catch {
        Write-Warn2 "WinPmem download failed: $($_.Exception.Message)"
        Write-Warn2 'Memory stage will be skipped until winpmem_mini_x64.exe is present under data/tools/winpmem/.'
    }
}

Write-Host "`n------------------------------------------------------------" -ForegroundColor White
Write-Ok 'Tools ready under data/tools/.'
Write-Host 'Next: run the dynamic stage —  dotnet run --project src/SWAV.Host -- dynamic'
