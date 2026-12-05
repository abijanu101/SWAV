#Requires -Version 5.1
<#
.SYNOPSIS
    SWAV setup (2/2): machine configuration.

.DESCRIPTION
    Applies the local machine settings SWAV needs: a Microsoft Defender folder
    exclusion for the project's data/ directory, and the Windows Sandbox optional
    feature used by the dynamic analysis stage.

    Why these are needed
    --------------------
    Defender exclusion: SWAV's positive corpus includes the EICAR antivirus test string
    - the industry's standard harmless, inert detection probe. Real-time AV (correctly)
    quarantines it on write, so without an exclusion the EICAR samples vanish before the
    scanner reads them and the signature row of the staircase reports nothing. The
    samples are inert test files, confined to data/; this exclusion only stops Defender
    from deleting the project's own test corpus.

    Windows Sandbox: the dynamic stage runs unresolved samples inside a disposable
    Hyper-V-backed VM (see docs/wsb.md). The feature ships with Windows Pro/Enterprise/
    Education but is off by default; enabling it needs admin and a reboot.

    What it does
    ------------
      - Ensures the data/ subdirectories exist.
      - Adds data/ to Defender's path exclusions (idempotent).
      - Enables the Windows Sandbox optional feature if absent (idempotent; may need reboot).
      - Adds an inbound firewall rule for the sandbox heartbeat port (idempotent).

    This script needs administrator rights and will offer to relaunch elevated.
    To undo later:  Remove-MpPreference -ExclusionPath "<project>\data"
                    Disable-WindowsOptionalFeature -Online -FeatureName "Containers-DisposableClientVM"
                    Remove-NetFirewallRule -DisplayName "SWAV Sandbox Heartbeat (TCP 48654 inbound)"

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
        Write-Host "     Run these in an elevated PowerShell instead:"
        Write-Host "       Add-MpPreference -ExclusionPath `"$dataDir`""
        Write-Host "       Enable-WindowsOptionalFeature -Online -FeatureName `"Containers-DisposableClientVM`" -All"
        Write-Host "       New-NetFirewallRule -DisplayName `"SWAV Sandbox Heartbeat (TCP 48654 inbound)`" -Direction Inbound -Action Allow -Protocol TCP -LocalPort 48654 -Profile Any"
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

# ---------------------------------------------------------------------------
# Windows Sandbox optional feature (running elevated here). Used by the dynamic
# stage; see docs/wsb.md. Idempotent; enabling it may require a reboot.
# ---------------------------------------------------------------------------
Write-Step "Configuring the Windows Sandbox feature"
$rebootNeeded = $false
$sandboxFeature = 'Containers-DisposableClientVM'
try {
    $feature = Get-WindowsOptionalFeature -Online -FeatureName $sandboxFeature -ErrorAction Stop
    if ($feature.State -eq 'Enabled') {
        Write-Ok "Windows Sandbox already enabled"
    } else {
        Write-Host "     Enabling $sandboxFeature (this can take a minute)..."
        $result = Enable-WindowsOptionalFeature -Online -FeatureName $sandboxFeature -All -NoRestart -ErrorAction Stop
        if ($result.RestartNeeded) { $rebootNeeded = $true }
        Write-Ok "Windows Sandbox enabled"
        Write-Host "     (Undo with:  Disable-WindowsOptionalFeature -Online -FeatureName `"$sandboxFeature`" )"
    }
} catch {
    Write-Warn2 "Could not enable Windows Sandbox: $($_.Exception.Message.Split([Environment]::NewLine)[0])"
    Write-Host "     It requires Windows Pro/Enterprise/Education with virtualization enabled."
    Write-Host "     The static pipeline is unaffected; only the dynamic stage needs it. See docs/wsb.md."
}

# ---------------------------------------------------------------------------
# Inbound firewall rule for the host heartbeat listener (running elevated here).
# The sandboxed runtime dials the host on this TCP port; without the rule the
# host's accept is silently blocked. Idempotent. See docs/wsb.md.
# ---------------------------------------------------------------------------
Write-Step "Configuring the heartbeat firewall rule"
$swavPort = 48654                       # must match SandboxProtocol.DefaultPort
$ruleName = "SWAV Sandbox Heartbeat (TCP $swavPort inbound)"
try {
    if (Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue) {
        Write-Ok "Firewall rule already present"
    } else {
        New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Action Allow `
            -Protocol TCP -LocalPort $swavPort -Profile Any -ErrorAction Stop | Out-Null
        Write-Ok "Firewall rule added (inbound TCP $swavPort)"
        Write-Host "     (Undo with:  Remove-NetFirewallRule -DisplayName `"$ruleName`" )"
    }
} catch {
    Write-Warn2 "Could not add the firewall rule: $($_.Exception.Message.Split([Environment]::NewLine)[0])"
    Write-Host "     Add it manually in an elevated PowerShell:"
    Write-Host "       New-NetFirewallRule -DisplayName `"$ruleName`" -Direction Inbound -Action Allow -Protocol TCP -LocalPort $swavPort -Profile Any"
}

Write-Host "`n------------------------------------------------------------" -ForegroundColor White
Write-Ok "Configuration complete."
if ($rebootNeeded) {
    Write-Warn2 "A REBOOT is required before Windows Sandbox can be used."
}
Write-Host "Now regenerate so the EICAR samples survive this time:"
Write-Host "  dotnet run --project src/SWAV.Host"
Write-Host "  dotnet run --project src/SWAV.Host -- staircase"
