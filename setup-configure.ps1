#Requires -Version 5.1
<#
.SYNOPSIS
    SWAV setup (2/2): machine configuration.

.DESCRIPTION
    Applies the one local setting SWAV needs to produce real results: a Microsoft
    Defender folder exclusion for the project's data/ directory.

    Why this is needed
    ------------------
    SWAV's positive corpus includes the EICAR antivirus test string - the industry's
    standard harmless, inert detection probe. Real-time AV (correctly) quarantines it
    on write, so without an exclusion the EICAR samples vanish before the scanner reads
    them and the signature row of the staircase reports nothing. The samples are inert
    test files, confined to data/; this exclusion only stops Defender from deleting the
    project's own test corpus.

    What it does
    ------------
      - Adds data/ to Defender's path exclusions (idempotent).
      - Ensures the data/ subdirectories exist.

    This script needs administrator rights and will offer to relaunch elevated.
    To undo later:  Remove-MpPreference -ExclusionPath "<project>\data"

.EXAMPLE
    ./setup-configure.ps1
#>
[CmdletBinding()]
param(
    # Internal: set when the script relaunches itself elevated, to pass the resolved path and avoid a loop.
    [string]$DataPathOverride
)

$ErrorActionPreference = 'Stop'

function Write-Step($msg) { Write-Host "`n==> $msg" -ForegroundColor Cyan }
function Write-Ok($msg)   { Write-Host "[ok] $msg" -ForegroundColor Green }
function Write-Warn2($msg){ Write-Host "[!]  $msg" -ForegroundColor Yellow }
function Write-Err2($msg) { Write-Host "[x]  $msg" -ForegroundColor Red }

# Resolve the data path (from the override when relaunched elevated, else from the script location).
if ($DataPathOverride) {
    $dataDir = $DataPathOverride
} else {
    $dataDir = Join-Path $PSScriptRoot 'data'
}

Write-Host "SWAV setup (2/2): configuration" -ForegroundColor White
Write-Host "Data directory: $dataDir"

# ---------------------------------------------------------------------------
# Ensure data subdirectories exist (harmless without admin).
# ---------------------------------------------------------------------------
Write-Step "Ensuring data directories exist"
foreach ($sub in @('', 'signatures', 'EMBER', 'generated')) {
    $p = if ($sub) { Join-Path $dataDir $sub } else { $dataDir }
    New-Item -ItemType Directory -Force -Path $p | Out-Null
}
Write-Ok "data/, data/signatures, data/EMBER, data/generated present"

# ---------------------------------------------------------------------------
# Admin check + self-elevation.
# ---------------------------------------------------------------------------
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)

if (-not $isAdmin) {
    Write-Step "Administrator rights required for the Defender exclusion"
    Write-Host "     Relaunching this script elevated (a UAC prompt will appear)..."
    try {
        $psExe = (Get-Process -Id $PID).Path   # pwsh.exe or powershell.exe, whichever is running
        Start-Process -FilePath $psExe -Verb RunAs -ArgumentList @(
            '-NoProfile', '-ExecutionPolicy', 'Bypass',
            '-File', $PSCommandPath,
            '-DataPathOverride', $dataDir
        )
        Write-Host "     An elevated window was opened to finish configuration."
    } catch {
        Write-Err2 "Could not elevate automatically: $($_.Exception.Message)"
        Write-Host "     Run this in an elevated PowerShell instead:"
        Write-Host "       Add-MpPreference -ExclusionPath `"$dataDir`""
    }
    return
}

# ---------------------------------------------------------------------------
# Defender exclusion (running elevated here).
# ---------------------------------------------------------------------------
Write-Step "Configuring the Microsoft Defender exclusion"
try {
    $pref = Get-MpPreference
} catch {
    Write-Warn2 "Defender cmdlets are unavailable (Get-MpPreference failed): $($_.Exception.Message)"
    Write-Host "     If you use a third-party AV, add a folder exclusion for:"
    Write-Host "       $dataDir"
    return
}

$already = @($pref.ExclusionPath) -contains $dataDir
if ($already) {
    Write-Ok "Defender already excludes: $dataDir"
} else {
    Add-MpPreference -ExclusionPath $dataDir
    Write-Ok "Added Defender exclusion: $dataDir"
    Write-Host "     (Undo with:  Remove-MpPreference -ExclusionPath `"$dataDir`" )"
}

Write-Host "`n------------------------------------------------------------" -ForegroundColor White
Write-Ok "Configuration complete."
Write-Host "Now regenerate so the EICAR samples survive this time:"
Write-Host "  dotnet run --project src/SWAV.Host"
Write-Host "  dotnet run --project src/SWAV.Host -- staircase"
