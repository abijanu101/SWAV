#Requires -Version 5.1
<#
.SYNOPSIS
    SWAV setup (1/2): dependency checks and downloads.

.DESCRIPTION
    Gets a fresh machine ready to BUILD and RUN SWAV. Does not change any system
    settings (that is setup-configure.ps1). Safe to re-run; each step is idempotent.

    Steps:
      1. Verify the .NET 10 SDK is installed.
      2. Restore + build the solution (pulls all NuGet packages, incl. native libyara via dnYara.NativePack).
      3. Download the public SHA-256 signature DB -> data/signatures/hashes.txt.
      4. (optional, -WithEmber) Download the EMBER feature subset and train data/EMBER/model.zip. Large (~GB streamed).

    After this, run setup-configure.ps1 once (as admin) to add the Defender exclusion,
    then: dotnet run --project src/SWAV.Host   and   dotnet run --project src/SWAV.Host -- staircase

.PARAMETER WithEmber
    Also download the EMBER 2018 feature subset and train the model. Streams a large
    archive and aborts early; best-effort, with a manual fallback printed on failure.

.PARAMETER Force
    Re-download data files even if they already exist.

.EXAMPLE
    ./setup-dependencies.ps1
    ./setup-dependencies.ps1 -WithEmber
#>
[CmdletBinding()]
param(
    [switch]$WithEmber,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$dataDir = Join-Path $root 'data'
$sigDir  = Join-Path $dataDir 'signatures'
$emberDir = Join-Path $dataDir 'EMBER'

function Write-Step($msg) { Write-Host "`n==> $msg" -ForegroundColor Cyan }
function Write-Ok($msg)   { Write-Host "[ok] $msg" -ForegroundColor Green }
function Write-Warn2($msg){ Write-Host "[!]  $msg" -ForegroundColor Yellow }
function Write-Err2($msg) { Write-Host "[x]  $msg" -ForegroundColor Red }

Write-Host "SWAV setup (1/2): dependencies & downloads" -ForegroundColor White
Write-Host "Project root: $root"

# ---------------------------------------------------------------------------
# 1. .NET 10 SDK
# ---------------------------------------------------------------------------
Write-Step "Checking the .NET SDK"
$dotnet = Get-Command dotnet -ErrorAction SilentlyContinue
if (-not $dotnet) {
    Write-Err2 "'dotnet' not found on PATH."
    Write-Host "     Install the .NET 10 SDK: https://dotnet.microsoft.com/download/dotnet/10.0"
    exit 1
}
$sdkVersion = (& dotnet --version).Trim()
$sdkMajor = 0
[void][int]::TryParse(($sdkVersion -split '\.')[0], [ref]$sdkMajor)
if ($sdkMajor -lt 10) {
    Write-Err2 "Found .NET SDK $sdkVersion but this project targets net10.0-windows."
    Write-Host "     Install the .NET 10 SDK: https://dotnet.microsoft.com/download/dotnet/10.0"
    exit 1
}
Write-Ok ".NET SDK $sdkVersion"

# ---------------------------------------------------------------------------
# 2. Restore + build
# ---------------------------------------------------------------------------
$sln = Join-Path $root 'SWAV.slnx'
Write-Step "Restoring NuGet packages"
& dotnet restore $sln
if ($LASTEXITCODE -ne 0) { Write-Err2 "Restore failed."; exit 1 }
Write-Ok "Packages restored (SSDEEP.NET, dnYara + native libyara, Microsoft.ML + LightGBM)"

Write-Step "Building the solution"
& dotnet build $sln -c Debug --no-restore
if ($LASTEXITCODE -ne 0) { Write-Err2 "Build failed."; exit 1 }
Write-Ok "Build succeeded"

# ---------------------------------------------------------------------------
# 3. Public SHA-256 signature DB
# ---------------------------------------------------------------------------
Write-Step "Signature database (public SHA-256)"
New-Item -ItemType Directory -Force -Path $sigDir | Out-Null
$hashesPath = Join-Path $sigDir 'hashes.txt'

if ((Test-Path $hashesPath) -and -not $Force) {
    $existing = @(Get-Content $hashesPath | Where-Object { $_ -match '^[0-9a-fA-F]{64}$' }).Count
    Write-Ok "hashes.txt already present ($existing hashes). Use -Force to re-download."
} else {
    $csvUrl = 'https://raw.githubusercontent.com/fudong-huang/hash-based-malware-family-clustering/main/data/dataset_10k.csv'
    Write-Host "     Downloading $csvUrl"
    try {
        $raw = (Invoke-WebRequest -Uri $csvUrl -UseBasicParsing -TimeoutSec 120).Content
        $hashes = [regex]::Matches($raw, '(?im)^[0-9a-fA-F]{64}$') | ForEach-Object { $_.Value.ToLower() } | Select-Object -Unique
        if ($hashes.Count -lt 1) { throw "No 64-hex hashes parsed from the CSV." }

        $header = @(
            '# SWAV signature database - SHA-256 of known-bad files.'
            '# Source: MalwareBazaar (abuse.ch) full export, mirrored at'
            '#   github.com/fudong-huang/hash-based-malware-family-clustering (data/dataset_10k.csv)'
            '# Public real-world malware hashes; our synthetic corpus is not expected to match any.'
        )
        Set-Content -Path $hashesPath -Value ($header + $hashes) -Encoding ascii
        Write-Ok "Wrote $($hashes.Count) hashes to data/signatures/hashes.txt"
    } catch {
        Write-Warn2 "Could not download the public hash DB: $($_.Exception.Message)"
        Write-Host "     SWAV still runs without it - the pipeline seeds the canonical EICAR hash at startup,"
        Write-Host "     so only the public 10k realism layer is missing. Re-run later with -Force to fetch it."
    }
}

# ---------------------------------------------------------------------------
# 4. EMBER model (optional, heavy)
# ---------------------------------------------------------------------------
if ($WithEmber) {
    Write-Step "EMBER model (optional, large download)"
    New-Item -ItemType Directory -Force -Path $emberDir | Out-Null
    $modelPath  = Join-Path $emberDir 'model.zip'
    $subsetPath = Join-Path $emberDir 'subset.jsonl'

    if ((Test-Path $modelPath) -and -not $Force) {
        Write-Ok "model.zip already present. Use -Force to rebuild."
    } else {
        $curl = Get-Command curl.exe -ErrorAction SilentlyContinue
        $tar  = Get-Command tar.exe  -ErrorAction SilentlyContinue
        if (-not $curl -or -not $tar) {
            Write-Warn2 "curl.exe and tar.exe are required for the EMBER download and were not both found."
        } else {
            try {
                Write-Host "     Streaming EMBER 2018 and extracting a 30k-row subset (this pulls a large archive)..."
                # Stream the bz2 tar, extract one member to stdout, keep only the first 30k rows, then stop.
                & curl.exe -sL 'https://ember.elastic.co/ember_dataset_2018_2.tar.bz2' |
                    & tar.exe -xjO ember2018/train_features_1.jsonl |
                    Select-Object -First 30000 |
                    Set-Content -Path $subsetPath -Encoding ascii
                if (-not (Test-Path $subsetPath) -or (Get-Item $subsetPath).Length -eq 0) {
                    throw "Subset extraction produced no data."
                }
                Write-Ok "Subset written to data/EMBER/subset.jsonl"

                Write-Host "     Training the model..."
                & dotnet run --project (Join-Path $root 'src/SWAV.Host') -- train-ember $subsetPath $modelPath
                if ($LASTEXITCODE -ne 0) { throw "train-ember failed." }
                Write-Ok "Trained data/EMBER/model.zip"
            } catch {
                Write-Warn2 "EMBER setup did not complete: $($_.Exception.Message)"
                Write-Host "     Manual fallback (run from the project root):"
                Write-Host '       curl -sL https://ember.elastic.co/ember_dataset_2018_2.tar.bz2 | tar -xjO ember2018/train_features_1.jsonl | head -n 30000 > data/EMBER/subset.jsonl'
                Write-Host '       dotnet run --project src/SWAV.Host -- train-ember data/EMBER/subset.jsonl data/EMBER/model.zip'
            }
        }
    }
} else {
    Write-Step "EMBER model (skipped)"
    Write-Host "     EMBER is optional - without a model the detector abstains (neutral 0.5 prior)."
    Write-Host "     To include it, re-run:  ./setup-dependencies.ps1 -WithEmber"
}

# ---------------------------------------------------------------------------
Write-Host "`n------------------------------------------------------------" -ForegroundColor White
Write-Ok "Dependencies ready."
Write-Host "Next:  ./setup-configure.ps1   (run once, as administrator - adds the Defender exclusion so EICAR samples survive)"
Write-Host "Then:  dotnet run --project src/SWAV.Host           # generate the corpus"
Write-Host "       dotnet run --project src/SWAV.Host -- staircase"
