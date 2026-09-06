param(
    [switch]$SkipSetup,
    [switch]$SkipDependencyInstall
)

$ErrorActionPreference = "Stop"
$repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\.."))
Set-Location $repoRoot

function Require-Command([string]$Name, [string]$Hint) {
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
        throw "$Name was not found. $Hint"
    }
}

function Invoke-Checked([string]$FilePath, [string[]]$Arguments, [string]$Label) {
    & $FilePath @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$Label failed with exit code $LASTEXITCODE."
    }
}

if (-not $IsWindows -and $env:OS -ne "Windows_NT") {
    throw "Windows bundles must be built on Windows."
}

Require-Command "python" "Install Python 3.11 or newer to build the packaged backend."
Require-Command "node" "Install Node.js 20 or newer to compile the frontend."
Require-Command "npm" "Install Node.js 20 or newer to compile the frontend."
Require-Command "cargo" "Install Rust through rustup to compile the desktop shell."

if (-not $SkipSetup) {
    Invoke-Checked "powershell" @(
        "-NoProfile",
        "-ExecutionPolicy", "Bypass",
        "-File", (Join-Path $repoRoot "setup.ps1"),
        "-Quiet"
    ) "Windows build setup"
}

$sidecarArguments = @(
    "-NoProfile",
    "-ExecutionPolicy", "Bypass",
    "-File", (Join-Path $repoRoot "build_sidecar.ps1"),
    "-SkipSetup"
)
if ($SkipDependencyInstall) { $sidecarArguments += "-SkipDependencyInstall" }
Invoke-Checked "powershell" $sidecarArguments "Python sidecar build"

if (-not (Test-Path (Join-Path $repoRoot "frontend\node_modules"))) {
    Invoke-Checked "npm" @("ci", "--prefix", "frontend") "Frontend dependency installation"
}
if (-not (Test-Path (Join-Path $repoRoot "tauri\node_modules"))) {
    Invoke-Checked "npm" @("ci", "--prefix", "tauri") "Tauri dependency installation"
}

Write-Host "[BPD] Building dependency-free Windows installers ..." -ForegroundColor Cyan
Invoke-Checked "npm" @(
    "--prefix", "tauri",
    "run", "tauri", "--",
    "build",
    "--target", "x86_64-pc-windows-msvc",
    "--bundles", "nsis,msi"
) "Tauri Windows bundle"

$bundleRoot = Join-Path $repoRoot "tauri\src-tauri\target\x86_64-pc-windows-msvc\release\bundle"
$installers = @(
    Get-ChildItem -Path $bundleRoot -Recurse -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Extension -in @(".exe", ".msi") }
)
if ($installers.Count -eq 0) {
    throw "The Tauri build completed without producing a Windows .exe or .msi installer under $bundleRoot."
}

$releaseRoot = Join-Path $repoRoot "tauri\src-tauri\target\x86_64-pc-windows-msvc\release"
$mainExecutable = Join-Path $releaseRoot "best-practices-doctor.exe"
$sidecarExecutable = Join-Path $repoRoot "tauri\src-tauri\binaries\python-backend-x86_64-pc-windows-msvc.exe"
if (-not (Test-Path $mainExecutable)) {
    throw "The portable application executable was not produced at $mainExecutable."
}
if (-not (Test-Path $sidecarExecutable)) {
    throw "The packaged Python sidecar was not produced at $sidecarExecutable."
}

$portableRoot = Join-Path $repoRoot "dist\Best-Practices-Doctor-Windows-x64"
New-Item -ItemType Directory -Path $portableRoot -Force | Out-Null
Copy-Item -LiteralPath $mainExecutable -Destination (Join-Path $portableRoot "Best Practices Doctor.exe") -Force
Copy-Item -LiteralPath $sidecarExecutable -Destination (Join-Path $portableRoot "python-backend.exe") -Force
Set-Content -LiteralPath (Join-Path $portableRoot "README.txt") -Encoding UTF8 -Value @"
Best Practices Doctor portable edition

Run "Best Practices Doctor.exe". Node.js, Python, and Rust are not required.
Keep python-backend.exe beside the main executable.
Windows may install Microsoft Edge WebView2 automatically if it is not already present.
"@
$portableArchive = Join-Path $repoRoot "dist\Best-Practices-Doctor-Windows-x64-portable.zip"
Compress-Archive -Path (Join-Path $portableRoot "*") -DestinationPath $portableArchive -CompressionLevel Optimal -Force

Write-Host "[BPD] Windows installer build complete:" -ForegroundColor Green
$installers | ForEach-Object { Write-Host "  $($_.FullName)" }
Write-Host "  $portableArchive"
