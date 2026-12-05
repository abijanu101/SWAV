<#
.SYNOPSIS
    SWAV dynamic-stage tools: fetch Sysmon, Hayabusa, WinPmem and Volatility 3 into data/tools/.

.DESCRIPTION
    The dynamic stage runs the sample in Windows Sandbox under Sysmon, scores the resulting event log with
    Hayabusa's Sigma ruleset (behavior), and captures a full RAM image with WinPmem that the host analyses with
    Volatility's windows.malfind (memory). See docs/wsb.md. All are external tools, fetched here into data/tools/
    (gitignored). The Sysmon config (data/tools/sysmon-config.xml) ships with the repo and is left untouched.

      - Sysmon    : https://learn.microsoft.com/sysinternals/downloads/sysmon  (download.sysinternals.com)
      - Hayabusa  : https://github.com/Yamato-Security/hayabusa  (latest GitHub release, win-x64)
      - WinPmem   : https://github.com/Velocidex/WinPmem  (pinned signed build — loads in the sandbox)
      - Volatility: pip volatility3, into a self-contained virtualenv (needs Python 3 on PATH)

    No administrator rights needed. Re-runnable; skips what is already present unless -Force is given.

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
# Each build self-loads a kernel driver, and Windows Sandbox enforces driver-signature policy (HVCI/DSE). Only the
# go-winpmem build's driver was found to load in WSB — the older cross-signed mini and winpmem64's PTE method are
# blocked. We fetch go-winpmem (primary) and winpmem64 (fallback); the dumper tries them in order. See docs/wsb.md.
# ---------------------------------------------------------------------------
Write-Step 'WinPmem'
# Pinned to the release that carries the signed go-winpmem build proven to load in the sandbox.
$winpmemRelease = 'v4.1.dev1'
$winpmemWanted = @(
    @{ Asset = 'go-winpmem_amd64_1.0-rc2_signed.exe'; Out = 'go-winpmem-signed.exe' },   # primary: driver loads in WSB
    @{ Asset = 'winpmem64.exe';                       Out = 'winpmem64.exe' }            # fallback (4.0.1, 2024)
)
$winpmemPrimary = Join-Path $winpmemDir 'go-winpmem-signed.exe'
if ((Test-Path $winpmemPrimary) -and -not $Force) {
    Write-Ok "WinPmem already present ($winpmemDir)"
} else {
    try {
        Write-Host "     Querying WinPmem release $winpmemRelease (Velocidex) ..."
        $release = Invoke-RestMethod -Uri "https://api.github.com/repos/Velocidex/WinPmem/releases/tags/$winpmemRelease" -UserAgent $ua
        foreach ($want in $winpmemWanted) {
            $asset = $release.assets | Where-Object { $_.name -eq $want.Asset } | Select-Object -First 1
            if (-not $asset) { Write-Warn2 "Asset $($want.Asset) not found in $winpmemRelease — skipping."; continue }
            $dest = Join-Path $winpmemDir $want.Out
            Write-Host "     Downloading $($asset.name) ..."
            Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $dest -UserAgent $ua
            if (Test-Path $dest) { Write-Ok "WinPmem -> $dest" }
        }
    } catch {
        Write-Warn2 "WinPmem download failed: $($_.Exception.Message)"
        Write-Warn2 'Memory stage will be skipped until an acquisition build is present under data/tools/winpmem/.'
    }
}

# ---------------------------------------------------------------------------
# Volatility 3 (host-side memory analysis)
# Runs windows.malfind over the RAM image the guest ships back; the host parses its CSV and scores it. Installed
# self-contained in its own virtualenv (data/tools/volatility/venv) so it needs no global Python packages — the host
# invokes venv/Scripts/vol.exe directly. Needs a Python 3 on PATH to create the venv. See docs/wsb.md.
# ---------------------------------------------------------------------------
Write-Step 'Volatility 3'
$volatilityDir = Join-Path $toolsDir 'volatility'
$venvDir = Join-Path $volatilityDir 'venv'
$volExe = Join-Path $venvDir 'Scripts/vol.exe'
if ((Test-Path $volExe) -and -not $Force) {
    Write-Ok "Volatility already present ($volExe)"
} else {
    $python = (Get-Command python -ErrorAction SilentlyContinue).Source
    if (-not $python) { $python = (Get-Command py -ErrorAction SilentlyContinue).Source }
    if (-not $python) {
        Write-Warn2 'No Python 3 found on PATH — cannot create the Volatility venv.'
        Write-Warn2 'Install Python 3, then re-run; memory analysis is skipped until data/tools/volatility/venv/Scripts/vol.exe exists.'
    } else {
        try {
            New-Item -ItemType Directory -Force -Path $volatilityDir | Out-Null
            Write-Host "     Creating virtualenv ($venvDir) ..."
            & $python -m venv $venvDir
            $venvPy = Join-Path $venvDir 'Scripts/python.exe'
            Write-Host '     Installing volatility3 (pip) ...'
            & $venvPy -m pip install --quiet --disable-pip-version-check --upgrade pip
            & $venvPy -m pip install --quiet --disable-pip-version-check volatility3
            if (Test-Path $volExe) { Write-Ok "Volatility -> $volExe" }
            else { Write-Warn2 "volatility3 installed but vol.exe not found under $venvDir" }
        } catch {
            Write-Warn2 "Volatility setup failed: $($_.Exception.Message)"
            Write-Warn2 'Memory analysis will be skipped until data/tools/volatility/venv/Scripts/vol.exe exists.'
        }
    }
}

Write-Host "`n------------------------------------------------------------" -ForegroundColor White
Write-Ok 'Tools ready under data/tools/.'
Write-Host 'Next: run the full pipeline —  dotnet run --project src/SWAV.Host -- scan'
