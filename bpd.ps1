# Unified Windows workflow entry point.
# Examples: .\bpd.ps1 setup | start | dev | web | run-all | build-windows
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet("setup", "start", "dev", "web", "run-all", "build-sidecar", "build-desktop", "build-windows", "smoke-packaged-backend", "smoke", "test")]
    [string]$Command = "start",
    [switch]$SkipPython,
    [switch]$SkipNode,
    [switch]$IncludeMcp,
    [switch]$Quiet,
    [ValidateSet("desktop", "web")]
    [string]$Mode = "desktop",
    [switch]$SkipSetup,
    [switch]$CleanPorts,
    [switch]$Check,
    [switch]$SkipSidecarBuild,
    [switch]$SkipDependencyInstall,
    [switch]$SkipMcp,
    [switch]$NoWatch,
    [int]$DiscoveryWaitSeconds = 120,
    [int]$StatusIntervalSeconds = 2,
    [int]$BackendPort = 0,
    [int]$FrontendPort = 1420,
    [switch]$RestartMcp,
    [switch]$AutoRestart,
    [switch]$SkipInstall,
    [int]$McpMaxRapidRestarts = 3,
    [int]$McpRapidExitSeconds = 8,
    [string]$SidecarPath = "tauri/src-tauri/binaries/python-backend-x86_64-pc-windows-msvc.exe",
    [int]$TimeoutSeconds = 45,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$RemainingArgs
)

$ErrorActionPreference = "Stop"

Import-Module (Join-Path $PSScriptRoot "scripts\BestPracticesDoctor.psm1") -Force -DisableNameChecking
Set-BPDRoot $PSScriptRoot

function Invoke-Setup {
param(
    [switch]$SkipPython,
    [switch]$SkipNode,
    [switch]$IncludeMcp,
    [switch]$Quiet
)


$ErrorActionPreference = "Stop"

function Write-SetupStatus([string]$Message, [string]$Type = "INFO") {
    if ($Quiet -and $Type -eq "INFO") { return }
    $prefix = switch ($Type) {
        "SUCCESS" { "OK" }
        "WARNING" { "WARN" }
        "ERROR" { "ERR" }
        default { "INFO" }
    }
    Write-Host "[$prefix] $Message"
}

function Require-Command([string]$Name, [string]$InstallHint) {
    $cmd = Get-Command $Name -ErrorAction SilentlyContinue
    if (-not $cmd) {
        throw "$Name was not found. $InstallHint"
    }
    return $cmd.Source
}

function Resolve-SupportedPython {
    $uv = Get-Command "uv" -ErrorAction SilentlyContinue
    if ($uv) {
        $uvPython312 = & $uv.Source python find 3.12 2>$null
        if ($LASTEXITCODE -eq 0 -and $uvPython312 -and (Test-Path $uvPython312.Trim())) {
            return $uvPython312.Trim()
        }
    }
    $py = Get-Command "py" -ErrorAction SilentlyContinue
    if ($py) {
        $pyPath = & $py.Source -3.12 -c "import sys; print(sys.executable)" 2>$null
        if ($LASTEXITCODE -eq 0 -and $pyPath -and (Test-Path $pyPath.Trim())) {
            return $pyPath.Trim()
        }
    }
    $candidateUv312 = Join-Path $env:APPDATA "uv\python\cpython-3.12-windows-x86_64-none\python.exe"
    if (Test-Path $candidateUv312) {
        return $candidateUv312
    }
    if ($uv) {
        $uvPython311 = & $uv.Source python find 3.11 2>$null
        if ($LASTEXITCODE -eq 0 -and $uvPython311 -and (Test-Path $uvPython311.Trim())) {
            return $uvPython311.Trim()
        }
    }
    $cmd = Get-Command "python" -ErrorAction SilentlyContinue
    if ($cmd) {
        return $cmd.Source
    }
    throw "Supported Python runtime (3.12 or 3.11) was not found. Install Python 3.12 or ensure it is accessible."
}

function Invoke-NativeChecked([string]$FilePath, [string[]]$Arguments, [string]$Label) {
    & $FilePath @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$Label failed with exit code $LASTEXITCODE."
    }
}

function Repair-PipIfNeeded([string]$PythonPath) {
    & $PythonPath -m pip --version *> $null
    if ($LASTEXITCODE -eq 0) { return }

    Reset-VenvPip $PythonPath

    & $PythonPath -m pip --version *> $null
    if ($LASTEXITCODE -ne 0) {
        throw "pip is still not importable after ensurepip repair."
    }
}

function Reset-VenvPip([string]$PythonPath) {
    Write-SetupStatus "Backend virtualenv pip is not importable; reinstalling pip with ensurepip ..." "WARNING"
    $sitePackages = & $PythonPath -c "import sysconfig; print(sysconfig.get_paths()['purelib'])"
    if ($LASTEXITCODE -ne 0 -or -not $sitePackages) {
        throw "Could not locate virtualenv site-packages for pip repair."
    }

    $sitePackagesPath = [System.IO.Path]::GetFullPath([string]$sitePackages)
    $venvRoot = [System.IO.Path]::GetFullPath((Join-Path (Split-Path (Split-Path $PythonPath -Parent) -Parent) ""))
    if (-not $sitePackagesPath.StartsWith($venvRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to repair pip outside backend virtualenv: $sitePackagesPath"
    }

    $pipPackage = Join-Path $sitePackagesPath "pip"
    if (Test-Path $pipPackage) {
        Remove-Item -LiteralPath $pipPackage -Recurse -Force
    }
    Get-ChildItem -Path $sitePackagesPath -Directory -Filter "pip-*.dist-info" -ErrorAction SilentlyContinue |
        ForEach-Object { Remove-Item -LiteralPath $_.FullName -Recurse -Force }

    & $PythonPath -m ensurepip --upgrade
    if ($LASTEXITCODE -ne 0) {
        throw "pip repair failed with exit code $LASTEXITCODE."
    }
}

function Invoke-PipInstallChecked([string]$PythonPath, [string[]]$Arguments, [string]$Label) {
    & $PythonPath -m pip @Arguments
    if ($LASTEXITCODE -eq 0) { return }

    Write-SetupStatus "$Label failed; repairing pip and retrying once ..." "WARNING"
    Reset-VenvPip $PythonPath

    & $PythonPath -m pip @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$Label failed with exit code $LASTEXITCODE."
    }
}

function Install-NpmWorkspace([string]$Dir) {
    $packageJson = Join-Path $Dir "package.json"
    if (-not (Test-Path $packageJson)) { return }

    $nodeModules = Join-Path $Dir "node_modules"
    if (Test-Path $nodeModules) {
        Write-SetupStatus "Node dependencies already installed in $Dir"
        return
    }

    Write-SetupStatus "Installing Node dependencies in $Dir ..."
    Invoke-NativeChecked "npm" @("--prefix", $Dir, "install") "npm install in $Dir"
}

$repoRoot = $PSScriptRoot
Set-Location $repoRoot

Write-SetupStatus "Preparing Best Practices Doctor development environment..."

if (-not $SkipNode) {
    $null = Require-Command "node" "Install Node.js 20 LTS or newer from https://nodejs.org/"
    $null = Require-Command "npm" "Install Node.js 20 LTS or newer from https://nodejs.org/"

    Install-NpmWorkspace (Join-Path $repoRoot "frontend")
    Install-NpmWorkspace (Join-Path $repoRoot "tauri")
    if ($IncludeMcp) {
        Install-NpmWorkspace (Join-Path $repoRoot "bpdoctor-mcp")
    }
}

if (-not $SkipPython) {
    $hostPython = Resolve-SupportedPython
    Write-SetupStatus "Selected Python interpreter: $hostPython"

    $backendDir = Join-Path $repoRoot "backend"
    $venvDir = Join-Path $backendDir ".venv"
    $venvPython = Join-Path $venvDir "Scripts\python.exe"
    $stampPath = Join-Path $venvDir ".bpd-setup-stamp"
    $pyprojectPath = Join-Path $backendDir "pyproject.toml"
    $requirementsPath = Join-Path $backendDir "requirements.txt"

    if (-not (Test-Path $venvPython)) {
        Write-SetupStatus "Creating backend virtual environment at backend\.venv with $hostPython ..."
        Invoke-NativeChecked $hostPython @("-m", "venv", $venvDir) "python venv creation"
    }

    $needsPythonInstall = -not (Test-Path $stampPath)
    if (-not $needsPythonInstall -and (Test-Path $pyprojectPath)) {
        $needsPythonInstall = (Get-Item $pyprojectPath).LastWriteTimeUtc -gt (Get-Item $stampPath).LastWriteTimeUtc
    }
    if (-not $needsPythonInstall -and (Test-Path $requirementsPath)) {
        $needsPythonInstall = (Get-Item $requirementsPath).LastWriteTimeUtc -gt (Get-Item $stampPath).LastWriteTimeUtc
    }
    if (-not $needsPythonInstall) {
        $previousErrorActionPreference = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        & $venvPython -c "import fastapi, uvicorn, pydantic, tree_sitter" *> $null
        $probeExitCode = $LASTEXITCODE
        $ErrorActionPreference = $previousErrorActionPreference
        if ($probeExitCode -ne 0) {
            $needsPythonInstall = $true
        }
    }

    if ($needsPythonInstall) {
        Write-SetupStatus "Installing backend Python dependencies ..."
        Repair-PipIfNeeded $venvPython
        Write-SetupStatus "Using virtualenv pip as-is to avoid partial self-upgrade corruption"
        Invoke-PipInstallChecked $venvPython @("install", "-r", $requirementsPath) "backend dependency install"
        Set-Content -Path $stampPath -Value (Get-Date).ToUniversalTime().ToString("o")
    }
    else {
        Write-SetupStatus "Backend Python dependencies already installed"
    }
}

$cargo = Get-Command cargo -ErrorAction SilentlyContinue
if (-not $cargo) {
    Write-SetupStatus "Rust/Cargo was not found. Install Rust from https://rustup.rs/ before building the desktop app." "WARNING"
}

Write-SetupStatus "Setup complete. Run npm start from the repository root." "SUCCESS"
}

function Invoke-Start {
param(
    [ValidateSet("desktop", "web")]
    [string]$Mode = "desktop",
    [switch]$SkipSetup,
    [switch]$CleanPorts,
    [switch]$Check,
    [int]$BackendPort = 0
)


$ErrorActionPreference = "Stop"
$repoRoot = $PSScriptRoot
Set-Location $repoRoot

function Require-Command([string]$Name, [string]$Hint) {
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
        throw "$Name is required. $Hint"
    }
}

Write-Host "[BPD] Preparing Best Practices Doctor ($Mode)..." -ForegroundColor Cyan

if (-not $SkipSetup -and -not $Check) {
    Invoke-Setup -Quiet
}

if ($Mode -eq "web") {
    $webPort = if ($BackendPort -gt 0) { $BackendPort } else { 8000 }
    Invoke-Web -BackendPort $webPort -FrontendPort $FrontendPort -SkipInstall -CleanPorts:$CleanPorts
    return
}

Require-Command "node" "Install Node.js 20 LTS or newer."
Require-Command "npm" "Install Node.js 20 LTS or newer."
Require-Command "cargo" "Install Rust using rustup, or run 'npm run web'."
$desktopBackendPort = if ($BackendPort -gt 0) { $BackendPort } else { 0 }

if ($Check) {
    $requiredPaths = @(
        "backend\.venv\Scripts\python.exe",
        "frontend\package.json",
        "tauri\package.json",
        "tauri\src-tauri\tauri.conf.json"
    )
    foreach ($relativePath in $requiredPaths) {
        if (-not (Test-Path (Join-Path $repoRoot $relativePath))) {
            throw "Required application path is missing: $relativePath"
        }
    }
    Write-Host "[BPD] Startup prerequisites are ready." -ForegroundColor Green
    exit 0
}

Import-Module (Join-Path $repoRoot "scripts\BestPracticesDoctor.psm1") -Force
Set-BPDRoot $repoRoot
if ($CleanPorts) {
    Stop-ProcessOnPort 1420
    if ($desktopBackendPort -gt 0) {
        Stop-ProcessOnPort $desktopBackendPort
    }
}

# Tauri owns the normal application lifecycle: it starts Vite, launches the
# Python backend, discovers its authenticated port, and stops it with the app.
$env:BPD_DEV_FORCE_PYTHON_BACKEND = "1"
if ($desktopBackendPort -gt 0) {
    $env:BPD_PORT = "$desktopBackendPort"
} else {
    Remove-Item Env:\BPD_PORT -ErrorAction SilentlyContinue
}

Write-Host "[BPD] Starting desktop app..." -ForegroundColor Green
& npm --prefix tauri run tauri -- dev --config src-tauri/tauri.dev.conf.json
exit $LASTEXITCODE
}

function Invoke-Dev {
param(
    [switch]$SkipSidecarBuild
)


$ErrorActionPreference = "Stop"

Import-Module "$PSScriptRoot\scripts\BestPracticesDoctor.psm1" -Force
Set-BPDRoot $PSScriptRoot

Push-Location (Get-BPDRoot)
try {
    Write-Host "Checking development dependencies ..."
    Invoke-Setup -Quiet

    $venvScripts = Join-Path $PSScriptRoot "backend\.venv\Scripts"
    $venvPython = Join-Path $venvScripts "python.exe"
    if (Test-Path $venvPython) {
        $env:VIRTUAL_ENV = Join-Path $PSScriptRoot "backend\.venv"
        $env:PATH = "$venvScripts;$env:PATH"
    }

    # Kill any running sidecar to avoid file locks during build
    Stop-BPDSidecar

    if (-not $SkipSidecarBuild) {
        Write-Host "Building Python sidecar ..."
        Invoke-BuildSidecar
    } else {
        Write-Host "Skipping sidecar build (requested)."
    }

    # Ensure dependencies are installed
    Install-NpmDependencies "frontend"
    Install-NpmDependencies "tauri"

    # Start Tauri dev (also starts Vite frontend via beforeDevCommand)
    Write-Host "Starting Tauri dev ..."
    npm --prefix tauri run tauri dev
}
finally {
    Pop-Location
}
}

function Invoke-Web {
param(
    [int]$BackendPort = 8000,
    [int]$FrontendPort = 1420,
    [switch]$SkipInstall,
    [switch]$CleanPorts
)


$ErrorActionPreference = "Stop"

function Write-WebStatus([string]$Message, [string]$Type = "INFO") {
    $prefix = switch ($Type) {
        "SUCCESS" { "OK" }
        "WARNING" { "WARN" }
        "ERROR" { "ERR" }
        default { "INFO" }
    }
    Write-Host "[$prefix] $Message"
}

function Ensure-PortFree([int]$Port) {
    try {
        $conns = Get-NetTCPConnection -LocalPort $Port -ErrorAction SilentlyContinue | Where-Object { $_.OwningProcess -ne 0 }
        foreach ($conn in $conns) {
            $proc = Get-Process -Id $conn.OwningProcess -ErrorAction SilentlyContinue
            if ($proc) {
                Write-WebStatus "Freeing port $Port from $($proc.ProcessName) (PID $($proc.Id))..." "WARNING"
                Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
            }
        }
    } catch {}
}

function Test-BackendHealth([string]$Url) {
    try {
        $response = Invoke-RestMethod -Uri "$Url/api/health" -TimeoutSec 2 -ErrorAction Stop
        return $response.status -eq "ok"
    } catch {
        return $false
    }
}

$repoRoot = $PSScriptRoot
$backendDir = Join-Path $repoRoot "backend"
$frontendDir = Join-Path $repoRoot "frontend"
$backendOut = Join-Path $repoRoot ".tmp-backend-web.out.log"
$backendErr = Join-Path $repoRoot ".tmp-backend-web.err.log"
$frontendOut = Join-Path $repoRoot ".tmp-frontend-web.out.log"
$frontendErr = Join-Path $repoRoot ".tmp-frontend-web.err.log"

if (-not $SkipInstall) {
    Invoke-Setup -Quiet
}

if ($CleanPorts) {
    Ensure-PortFree $BackendPort
    Ensure-PortFree $FrontendPort
}

$venvScripts = Join-Path $backendDir ".venv\Scripts"
$python = Join-Path $venvScripts "python.exe"
if (-not (Test-Path $python)) {
    $python = "python"
}
else {
    $env:VIRTUAL_ENV = Join-Path $backendDir ".venv"
    $env:PATH = "$venvScripts;$env:PATH"
}

$npmCmd = "npm.cmd"
try {
    $resolvedNpm = Get-Command npm.cmd -ErrorAction SilentlyContinue
    if ($resolvedNpm) {
        $npmCmd = $resolvedNpm.Source
    } else {
        $resolvedNpm = Get-Command npm -ErrorAction SilentlyContinue
        if ($resolvedNpm) { $npmCmd = $resolvedNpm.Source }
    }
} catch {}

foreach ($log in @($backendOut, $backendErr, $frontendOut, $frontendErr)) {
    if (Test-Path $log) { Remove-Item $log -Force -ErrorAction SilentlyContinue }
}

$env:BPD_PORT = "$BackendPort"
$env:BPD_REQUIRE_AUTH = "false"
$env:VITE_BPDOCTOR_API_BASE_URL = "http://127.0.0.1:$BackendPort/api"

Write-WebStatus "Starting backend on http://127.0.0.1:$BackendPort ..."
$backendProc = Start-Process -FilePath $python -ArgumentList @("main.py") -WorkingDirectory $backendDir -PassThru -NoNewWindow -RedirectStandardOutput $backendOut -RedirectStandardError $backendErr

$backendUrl = "http://127.0.0.1:$BackendPort"
$deadline = (Get-Date).AddSeconds(30)
while ((Get-Date) -lt $deadline) {
    if (Test-BackendHealth $backendUrl) { break }
    Start-Sleep -Milliseconds 500
}

if (-not (Test-BackendHealth $backendUrl)) {
    Write-WebStatus "Backend did not become healthy. See $backendErr" "ERROR"
    try { Stop-Process -Id $backendProc.Id -Force -ErrorAction SilentlyContinue } catch {}
    exit 1
}

Write-WebStatus "Starting frontend on http://127.0.0.1:$FrontendPort ..." "SUCCESS"
$frontendProc = Start-Process -FilePath $npmCmd -ArgumentList @("run", "dev", "--", "--host", "127.0.0.1", "--port", "$FrontendPort") -WorkingDirectory $frontendDir -PassThru -NoNewWindow -RedirectStandardOutput $frontendOut -RedirectStandardError $frontendErr

Write-Host ""
Write-WebStatus "Web mode ready" "SUCCESS"
Write-Host "  App:     http://127.0.0.1:$FrontendPort"
Write-Host "  Backend: $backendUrl"
Write-Host "  Browser mode: paste an absolute local project path in the app; folder browsing is desktop-only."
Write-Host "  Logs:"
Write-Host "    Get-Content -Wait $backendOut"
Write-Host "    Get-Content -Wait $backendErr"
Write-Host "    Get-Content -Wait $frontendOut"
Write-Host "    Get-Content -Wait $frontendErr"
Write-Host ""
Write-Host "Press Ctrl+C to stop."

try {
    while ($true) {
        $backendAlive = Get-Process -Id $backendProc.Id -ErrorAction SilentlyContinue
        $frontendAlive = Get-Process -Id $frontendProc.Id -ErrorAction SilentlyContinue
        if (-not $backendAlive -or -not $frontendAlive) {
            Write-WebStatus "A service stopped; shutting down." "WARNING"
            break
        }
        Start-Sleep -Seconds 2
    }
}
finally {
    try { Stop-Process -Id $backendProc.Id -Force -ErrorAction SilentlyContinue } catch {}
    try { Stop-Process -Id $frontendProc.Id -Force -ErrorAction SilentlyContinue } catch {}
    Write-WebStatus "Web mode stopped" "INFO"
}
}

function Invoke-RunAll {
param(
    [switch]$SkipSidecarBuild,
    [switch]$SkipMcp,
    [switch]$NoWatch,
    [int]$DiscoveryWaitSeconds = 120,
    [int]$StatusIntervalSeconds = 2,
    [int]$BackendPort = 50501,
    [switch]$RestartMcp,
    [switch]$AutoRestart,
    [switch]$CleanPorts,
    [switch]$SkipInstall,
    [int]$McpMaxRapidRestarts = 3,
    [int]$McpRapidExitSeconds = 8,
    [string]$McpWorkspaceRoot = ""
)


# Advanced contributor launcher. Normal users should run `npm start`, which
# lets Tauri own the frontend/backend lifecycle without starting MCP tooling.

$ErrorActionPreference = "Stop"

function Ensure-PortFree([int]$Port) {
    try {
        $conns = Get-NetTCPConnection -LocalPort $Port -ErrorAction SilentlyContinue | Where-Object { $_.OwningProcess -ne 0 }
        foreach ($c in $conns) {
            try {
                $p = Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue
                if ($p) {
                    Write-Host "Freeing port $Port from $($p.ProcessName) (PID $($p.Id))..."
                    Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
                    Start-Sleep -Milliseconds 500
                }
            } catch {}
        }
    } catch {}
}

function Ensure-NpmInstall([string]$Dir) {
    Install-NpmDependencies $Dir
}

function Get-RunIdFromTauriLogs([string]$LogPath, [datetime]$StartTime, [int]$MaxWaitSeconds = 15) {
    return Get-RunIdFromLogs -LogPath $LogPath -StartTime $StartTime -MaxWaitSeconds $MaxWaitSeconds
}

function Read-JsonFile([string]$Path) {
    return Read-DiscoveryFile -Path $Path
}

function Write-Status([string]$Message, [string]$Type = "INFO") {
    Write-BPDStatus $Message $Type
}

# Main execution
Write-Status "Starting Best Practices Doctor contributor services..." "INFO"

$repoRoot = $PSScriptRoot
$effectiveMcpWorkspaceRoot = $repoRoot
if (-not [string]::IsNullOrWhiteSpace($McpWorkspaceRoot)) {
    $effectiveMcpWorkspaceRoot = [System.IO.Path]::GetFullPath($McpWorkspaceRoot)
} elseif (-not [string]::IsNullOrWhiteSpace($env:BPDOCTOR_WORKSPACE_ROOT)) {
    $effectiveMcpWorkspaceRoot = [System.IO.Path]::GetFullPath($env:BPDOCTOR_WORKSPACE_ROOT)
}
$npmCmd = "npm.cmd"
try {
    $resolvedNpm = Get-Command npm.cmd -ErrorAction SilentlyContinue
    if ($resolvedNpm) {
        $npmCmd = $resolvedNpm.Source
    } else {
        $resolvedNpm = Get-Command npm -ErrorAction SilentlyContinue
        if ($resolvedNpm) { $npmCmd = $resolvedNpm.Source }
    }
} catch {}
$mcpDir = Join-Path $repoRoot "bpdoctor-mcp"

if (-not $SkipInstall) {
    Write-Status "Running quick setup check..." "INFO"
    Invoke-Setup -Quiet
}

$venvScripts = Join-Path $repoRoot "backend\.venv\Scripts"
$venvPython = Join-Path $venvScripts "python.exe"
if (Test-Path $venvPython) {
    $env:VIRTUAL_ENV = Join-Path $repoRoot "backend\.venv"
    $env:PATH = "$venvScripts;$env:PATH"
    Write-Status "Using backend virtualenv: backend\.venv" "SUCCESS"
}

# Clean ports if requested
if ($CleanPorts) {
    Write-Status "Cleaning up common ports..." "INFO"
    Ensure-PortFree 1420
    Ensure-PortFree 8000
    Ensure-PortFree 27696
    Ensure-PortFree $BackendPort
}

# Ensure Vite port is free
Ensure-PortFree 1420
# Ensure configured backend port is free to avoid fallback to random/failed start.
Ensure-PortFree $BackendPort

# Install dependencies
Write-Status "Checking dependencies..." "INFO"
Ensure-NpmInstall (Join-Path $repoRoot "frontend")
Ensure-NpmInstall (Join-Path $repoRoot "tauri")
Ensure-NpmInstall $mcpDir

# Start Tauri
Write-Status "Starting Tauri development server..." "INFO"
$tauriOut = Join-Path $repoRoot ".tmp-tauri-dev.out.log"
$tauriErr = Join-Path $repoRoot ".tmp-tauri-dev.err.log"
foreach ($p in @($tauriOut, $tauriErr)) { 
    if (Test-Path $p) { Remove-Item $p -Force -ErrorAction SilentlyContinue 
    }
}

$tauriArgs = @("--prefix", "tauri", "run", "tauri", "--", "dev", "--config", "src-tauri/tauri.dev.conf.json")
if ($NoWatch) { $tauriArgs += @("--no-watch") }
if ($SkipSidecarBuild) { $tauriArgs += @("--no-default-features") }

$scriptStartTime = Get-Date
$scriptStartTimeUtc = $scriptStartTime.ToUniversalTime()

# Default in dev: force python backend so the UI always uses the latest backend code
# without requiring rebuilding (and fighting Windows .exe locks).
if (-not $env:BPD_DEV_FORCE_PYTHON_BACKEND) { $env:BPD_DEV_FORCE_PYTHON_BACKEND = "1" }
# Force deterministic backend port so MCP settings remain stable across runs.
$env:BPD_PORT = "$BackendPort"
Write-Status "Forcing backend port via BPD_PORT=$BackendPort" "INFO"

$tauriProc = Start-Process -FilePath $npmCmd -ArgumentList $tauriArgs -WorkingDirectory $repoRoot -PassThru -NoNewWindow -RedirectStandardOutput $tauriOut -RedirectStandardError $tauriErr

if ($SkipMcp) {
    Write-Status "MCP start skipped by request" "WARNING"
    Write-Status "Tauri PID: $($tauriProc.Id)" "INFO"
    Write-Status "Frontend: http://localhost:1420" "SUCCESS"
    Write-Host "Logs:"
    Write-Host "  Get-Content -Wait $tauriOut"
    Write-Host "  Get-Content -Wait $tauriErr"
    
    $offOut = 0L
    $offErr = 0L
    while ($true) {
        try {
            if (-not (Get-Process -Id $tauriProc.Id -ErrorAction SilentlyContinue)) { 
                Write-Status "Tauri process ended" "INFO"
                break 
            }
        } catch { break }

        foreach ($l in (Tail-FromOffset $tauriOut ([ref]$offOut))) { 
            if ($l) { Write-Host "[tauri:out] $l" } 
        }
        foreach ($l in (Tail-FromOffset $tauriErr ([ref]$offErr))) { 
            if ($l) { Write-Host "[tauri:err] $l" } 
        }
        Start-Sleep -Seconds $StatusIntervalSeconds
    }
    exit 0
}

# Wait for backend discovery with enhanced monitoring
Write-Status "Waiting for backend discovery..." "INFO"
$deadline = (Get-Date).AddSeconds($DiscoveryWaitSeconds)
$discoveryPath = $null
$backendUrl = $null
$backendHealthy = $false
$backendStartupFailure = $null
$staleDiscoveryWarned = $false

# Prefer the discovery file for THIS Tauri run (avoids stale ports/tokens).
$runId = Get-RunIdFromTauriLogs $tauriOut $scriptStartTime 60
if ($runId) {
    Write-Status "Tauri run_id detected: $runId" "INFO"
} else {
    Write-Status "Tauri run_id not detected yet; falling back to newest discovery file" "WARNING"
}

while ((Get-Date) -lt $deadline) {
    if (-not (Get-Process -Id $tauriProc.Id -ErrorAction SilentlyContinue)) {
        $backendStartupFailure = "Tauri process exited before backend discovery completed."
        break
    }
    try {
        if (Test-Path $tauriOut) {
            $tauriLog = Get-Content -Raw -Path $tauriOut -ErrorAction SilentlyContinue
            if ($tauriLog -match 'Backend Terminated:.*code:\s*Some\(([1-9][0-9]*)\)') {
                $backendStartupFailure = "Python backend exited with code $($matches[1])."
                break
            }
        }
    } catch {}

    if ($runId) {
        $discoveryPath = Get-DiscoveryFileForRunId $runId
    } else {
        $discoveryPath = Get-LatestDiscoveryFile
    }
    $backendInfo = $null
    
    # Try discovery file first
    if ($discoveryPath) {
        try {
            # Only accept discovery files created after this script started
            $fileTime = (Get-Item $discoveryPath).LastWriteTimeUtc
            if ($fileTime -lt $scriptStartTimeUtc.AddSeconds(-5)) {
                if (-not $staleDiscoveryWarned) {
                    Write-Status "Ignoring old discovery file, waiting for new one..." "WARNING"
                    $staleDiscoveryWarned = $true
                }
            } else {
                $disc = Read-JsonFile $discoveryPath
                if ($disc.port -and -not [string]::IsNullOrWhiteSpace([string]$disc.token)) {
                    $backendInfo = @{
                        Host = if ($disc.host) { $disc.host } else { "127.0.0.1" }
                        Port = $disc.port
                        Token = $disc.token
                    }
                } else {
                    Write-Status "Discovery file is missing its port or authentication token, retrying..." "WARNING"
                }
            }
        } catch {
            Write-Status "Discovery file found but invalid, retrying..." "WARNING"
        }
    }

    # A health response alone is insufficient: desktop launches enforce the
    # per-run discovery token, so MCP must wait for authenticated discovery.
    
    if ($backendInfo) {
        $apiHost = $backendInfo.Host
        $apiPort = $backendInfo.Port
        $apiToken = $backendInfo.Token
        $backendUrl = "http://$apiHost`:$apiPort"
        
        # Test backend health
        if (Test-BackendHealth $backendUrl) {
            Write-Status "Backend discovered and healthy: $backendUrl" "SUCCESS"
            $backendHealthy = $true
            break
        } else {
            Write-Status "Backend found but not healthy yet, retrying..." "WARNING"
        }
    }
    
    # Show progress
    $elapsed = [math]::Round(($deadline - (Get-Date)).TotalSeconds)
    Write-Host "`rWaiting for backend... ${elapsed}s remaining" -NoNewline
    Start-Sleep -Milliseconds 500
}

if (-not $backendHealthy) {
    Write-Host "`r"
    if ($backendStartupFailure) {
        Write-Status $backendStartupFailure "ERROR"
    } else {
        Write-Status "No healthy backend discovered within $DiscoveryWaitSeconds seconds" "ERROR"
    }
    Write-Status "Recent Tauri backend output:" "WARNING"
    if (Test-Path $tauriOut) {
        Get-Content -Tail 35 $tauriOut | ForEach-Object { Write-Host "  $_" }
    }
    Write-Status "Tauri PID: $($tauriProc.Id)" "INFO"
    Write-Host "Logs:"
    Write-Host "  Get-Content -Wait $tauriOut"
    Write-Host "  Get-Content -Wait $tauriErr"
    exit 1
}

# Start MCP
Write-Status "Starting MCP server..." "INFO"
$mcpOut = Join-Path $repoRoot ".tmp-bpdoctor-mcp.out.log"
$mcpErr = Join-Path $repoRoot ".tmp-bpdoctor-mcp.err.log"
foreach ($p in @($mcpOut, $mcpErr)) { 
    if (Test-Path $p) { Remove-Item $p -Force -ErrorAction SilentlyContinue 
    }
}

$mcpConfig = @{
    "mcpServers" = @{
        "bpdoctor" = @{
            "command" = $npmCmd
            "args" = @("run", "dev")
            "disabled" = $false
            "cwd" = $mcpDir
            "workingDirectory" = $mcpDir
            "env" = @{
                "BPDOCTOR_API_BASE_URL" = $backendUrl
                "BPDOCTOR_API_TOKEN" = $apiToken
                # If token is missing (fixed-port fallback mode), prevent MCP from using
                # stale token from old discovery files.
                "BPDOCTOR_DISABLE_DISCOVERY_TOKEN" = $(if ([string]::IsNullOrWhiteSpace($apiToken)) { "1" } else { "0" })
                "BPDOCTOR_WORKSPACE_ROOT" = $effectiveMcpWorkspaceRoot
            }
        }
    }
}

$runtimeConfigDir = Join-Path $repoRoot ".bpdoctor\runtime"
New-Item -ItemType Directory -Path $runtimeConfigDir -Force | Out-Null
$configPath = Join-Path $runtimeConfigDir "mcp-config-dynamic.json"
$mcpConfig | ConvertTo-Json -Depth 10 | Set-Content -Path $configPath
Write-Status "Dynamic MCP config created: $configPath" "SUCCESS"

$mcpConfigPortable = @{
    "mcpServers" = @{
        "bpdoctor" = @{
            "command" = $npmCmd
            "args" = @("--prefix", $mcpDir, "run", "dev")
            "disabled" = $false
            "env" = @{
                "BPDOCTOR_API_BASE_URL" = $backendUrl
                "BPDOCTOR_API_TOKEN" = $apiToken
                "BPDOCTOR_DISABLE_DISCOVERY_TOKEN" = $(if ([string]::IsNullOrWhiteSpace($apiToken)) { "1" } else { "0" })
                "BPDOCTOR_WORKSPACE_ROOT" = $effectiveMcpWorkspaceRoot
            }
        }
    }
}
$portableConfigPath = Join-Path $runtimeConfigDir "mcp-config-portable.json"
$mcpConfigPortable | ConvertTo-Json -Depth 10 | Set-Content -Path $portableConfigPath
Write-Status "Portable MCP config created: $portableConfigPath" "SUCCESS"

$env:BPDOCTOR_API_BASE_URL = $backendUrl
$env:BPDOCTOR_API_TOKEN = $apiToken
$env:BPDOCTOR_DISABLE_DISCOVERY_TOKEN = $(if ([string]::IsNullOrWhiteSpace($apiToken)) { "1" } else { "0" })
$env:BPDOCTOR_WORKSPACE_ROOT = $effectiveMcpWorkspaceRoot

$mcpProc = Start-Process -FilePath $npmCmd -ArgumentList @("run", "dev") -WorkingDirectory $mcpDir -PassThru -NoNewWindow -RedirectStandardOutput $mcpOut -RedirectStandardError $mcpErr
$mcpLastStartAt = Get-Date
$mcpRapidRestarts = 0
$mcpRestartSuppressed = $false
$mcpDownWarned = $false

Write-Host "`n"
Write-Status "All services started successfully!" "SUCCESS"
Write-Host "Service Status:"
Write-Host "  Frontend (Vite): http://localhost:1420"
Write-Host "  Tauri App: Running (PID $($tauriProc.Id))"
Write-Host "  Backend API: $backendUrl"
Write-Host "  MCP Server: Running (PID $($mcpProc.Id))"
Write-Host "  MCP Workspace Root: $effectiveMcpWorkspaceRoot"
Write-Host "  MCP Config: $configPath"
Write-Host "  Portable MCP Config: $portableConfigPath"
Write-Host "`nLive Logs:"
Write-Host "  Get-Content -Wait $tauriOut"
Write-Host "  Get-Content -Wait $tauriErr"
Write-Host "  Get-Content -Wait $mcpOut"
Write-Host "  Get-Content -Wait $mcpErr"
Write-Host "`nIDE MCP Configuration:"
Write-Host "  Copy the contents of: $configPath"
Write-Host "  If your IDE rejects cwd/workingDirectory, copy: $portableConfigPath"
Write-Host "  Or use these settings in your IDE:"
Write-Host "  - Command: $npmCmd"
Write-Host "  - Args: run dev"
Write-Host "  - Working Directory: $mcpDir"
Write-Host "  - Environment Variables: Set from discovery file"

# Monitor all services
$offTauriOut = 0L
$offTauriErr = 0L
$offMcpOut = 0L
$offMcpErr = 0L

try {
    while ($true) {
        $tauriAlive = $false
        $mcpAlive = $false
        
        try {
            if (Get-Process -Id $tauriProc.Id -ErrorAction SilentlyContinue) { $tauriAlive = $true }
        } catch {}
        
        try {
            if (Get-Process -Id $mcpProc.Id -ErrorAction SilentlyContinue) { $mcpAlive = $true }
        } catch {}
        
        if (-not $tauriAlive) {
            Write-Status "Tauri process ended, shutting down..." "WARNING"
            break
        }
        
        if (-not $mcpAlive -and -not $SkipMcp) {
            if (-not $mcpDownWarned) {
                Write-Status "MCP process ended." "WARNING"
                $mcpDownWarned = $true
            }

            if (($AutoRestart -or $RestartMcp) -and -not $mcpRestartSuppressed) {
                $uptimeSeconds = [math]::Round(((Get-Date) - $mcpLastStartAt).TotalSeconds, 2)
                if ($uptimeSeconds -lt $McpRapidExitSeconds) {
                    $mcpRapidRestarts += 1
                } else {
                    $mcpRapidRestarts = 0
                }

                if ($mcpRapidRestarts -ge $McpMaxRapidRestarts) {
                    $mcpRestartSuppressed = $true
                    Write-Status "MCP exited too quickly $mcpRapidRestarts times (uptime ${uptimeSeconds}s). Auto-restart suppressed to prevent loop." "ERROR"
                } else {
                    Write-Status "Restarting MCP..." "WARNING"
                    Start-Sleep -Seconds 2
                    $mcpProc = Start-Process -FilePath $npmCmd -ArgumentList @("run", "dev") -WorkingDirectory $mcpDir -PassThru -NoNewWindow -RedirectStandardOutput $mcpOut -RedirectStandardError $mcpErr
                    $mcpLastStartAt = Get-Date
                    $mcpDownWarned = $false
                    Write-Status "MCP restarted (PID $($mcpProc.Id))" "SUCCESS"
                }
            }
        } elseif ($mcpAlive) {
            $mcpDownWarned = $false
        }
        
        foreach ($l in (Tail-FromOffset $tauriOut ([ref]$offTauriOut))) { 
            if ($l) { Write-Host "[tauri:out] $l" } 
        }
        foreach ($l in (Tail-FromOffset $tauriErr ([ref]$offTauriErr))) { 
            if ($l) { Write-Host "[tauri:err] $l" } 
        }
        foreach ($l in (Tail-FromOffset $mcpOut ([ref]$offMcpOut))) { 
            if ($l) { Write-Host "[mcp:out] $l" } 
        }
        foreach ($l in (Tail-FromOffset $mcpErr ([ref]$offMcpErr))) { 
            if ($l) { Write-Host "[mcp:err] $l" } 
        }
        
        Start-Sleep -Seconds $StatusIntervalSeconds
    }
}
finally {
    Write-Status "Terminating launcher child processes..." "INFO"
    if ($mcpProc) {
        try { Stop-Process -Id $mcpProc.Id -Force -ErrorAction SilentlyContinue } catch {}
    }
    if ($tauriProc) {
        try { Stop-Process -Id $tauriProc.Id -Force -ErrorAction SilentlyContinue } catch {}
    }
    Write-Status "Shutdown complete" "INFO"
}
}

function Invoke-BuildSidecar {
param(
    [switch]$SkipSetup,
    [switch]$SkipDependencyInstall
)


# Build configuration
$ErrorActionPreference = "Stop"

$SIDE_CAR_NAME = "python-backend"
$TARGET_TRIPLE = "x86_64-pc-windows-msvc"
$OUTPUT_NAME = "$SIDE_CAR_NAME-$TARGET_TRIPLE"
if (-not $SkipSetup) {
    Invoke-Setup -SkipNode -Quiet
}

$PYTHON = Join-Path $PSScriptRoot "backend\.venv\Scripts\python.exe"
if (-not (Test-Path $PYTHON)) {
    $PYTHON = "python"
}

# Ensure we are in the backend directory
Push-Location (Join-Path $PSScriptRoot "backend")
try {

if (-not $SkipDependencyInstall) {
    # Ensure Python dependencies are present (one-command developer/build experience).
    & $PYTHON -m pip install -r requirements.txt
    if ($LASTEXITCODE -ne 0) { throw "Backend dependency installation failed with exit code $LASTEXITCODE." }

    & $PYTHON -m pip install pyinstaller
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller installation failed with exit code $LASTEXITCODE." }
}

# Build the executable using the spec file (keeps hiddenimports/collect-all in one place).
# --clean avoids stale cached modules when iterating quickly.
& $PYTHON -m PyInstaller --noconfirm --clean python-backend.spec
if ($LASTEXITCODE -ne 0) { throw "PyInstaller build failed with exit code $LASTEXITCODE." }

# Create the binary directory in tauri/src-tauri if it doesn't exist
$BIN_DIR = "../tauri/src-tauri/binaries"
if (-not (Test-Path $BIN_DIR)) {
    New-Item -ItemType Directory -Path $BIN_DIR
}

# If an older sidecar is still running, the destination EXE can be locked on Windows.
# Kill the running sidecar process so we can overwrite the binary deterministically.
$DEST_EXE = Join-Path $BIN_DIR "$OUTPUT_NAME.exe"
$PROC_NAME = [System.IO.Path]::GetFileNameWithoutExtension($DEST_EXE)
Get-Process -Name $PROC_NAME -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 250

# Move and rename the executable to the tauri binaries folder
try {
    Move-Item "dist/$SIDE_CAR_NAME.exe" "$BIN_DIR/$OUTPUT_NAME.exe" -Force
} catch {
    Write-Host "Failed to overwrite the sidecar binary at $BIN_DIR/$OUTPUT_NAME.exe"
    Write-Host "Most likely it is still running (Windows locks .exe files)."
    Write-Host "Close the Tauri app / stop the sidecar process, then rerun build."
    Write-Host "If you just want to start the app without rebuilding the sidecar, run: .\\bpd.ps1 dev -SkipSidecarBuild"
    throw
}

Write-Host "Sidecar built and moved to $BIN_DIR/$OUTPUT_NAME.exe"
}
finally {
    Pop-Location
}
}

function Invoke-BuildWindows {
param(
    [switch]$SkipSetup,
    [switch]$SkipDependencyInstall
)


$ErrorActionPreference = "Stop"
$repoRoot = $PSScriptRoot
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
    Invoke-Setup -Quiet
}

$sidecarArguments = @{
    SkipSetup = $true
    SkipDependencyInstall = $SkipDependencyInstall
}
Invoke-BuildSidecar @sidecarArguments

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
}

function Invoke-SmokePackagedBackend {
param(
    [string]$SidecarPath = "tauri/src-tauri/binaries/python-backend-x86_64-pc-windows-msvc.exe",
    [int]$TimeoutSeconds = 45
)


$ErrorActionPreference = "Stop"
$repoRoot = $PSScriptRoot
$resolvedSidecar = [System.IO.Path]::GetFullPath((Join-Path $repoRoot $SidecarPath))
if (-not (Test-Path -LiteralPath $resolvedSidecar)) {
    throw "Packaged backend was not found: $resolvedSidecar"
}

$runId = "ci-$([guid]::NewGuid().ToString('N'))"
$smokeRoot = Join-Path ([System.IO.Path]::GetTempPath()) "bpd-sidecar-$runId"
New-Item -ItemType Directory -Path $smokeRoot -Force | Out-Null
$previousAppData = $env:BPD_APP_DATA_DIR
$env:BPD_APP_DATA_DIR = $smokeRoot
$process = $null

try {
    $startArguments = @{
        FilePath = $resolvedSidecar
        ArgumentList = @("--run-id", $runId)
        PassThru = $true
        WindowStyle = "Hidden"
    }
    $process = Start-Process @startArguments

    $discoveryPath = Join-Path $smokeRoot "bpd-discovery-$runId.json"
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $healthy = $false
    while ((Get-Date) -lt $deadline) {
        if ($process.HasExited) {
            throw "Packaged backend exited before becoming healthy (exit code $($process.ExitCode))."
        }
        if (Test-Path -LiteralPath $discoveryPath) {
            try {
                $discovery = Get-Content -LiteralPath $discoveryPath -Raw | ConvertFrom-Json
                $headers = @{ Authorization = "Bearer $($discovery.token)" }
                $health = Invoke-RestMethod -Uri "http://127.0.0.1:$($discovery.port)/api/health" -Headers $headers -TimeoutSec 5
                if ($health.status -eq "ok") {
                    Write-Host "[BPD] Packaged backend health check passed on port $($discovery.port)." -ForegroundColor Green
                    $healthy = $true
                    break
                }
            }
            catch {
                # The discovery file can appear just before the HTTP listener is ready.
            }
        }
        Start-Sleep -Milliseconds 500
        $process.Refresh()
    }
    if (-not $healthy) {
        throw "Packaged backend did not become healthy within $TimeoutSeconds seconds."
    }

    # Health alone only proves that the HTTP process started. Rules are loaded
    # dynamically, so assert that the packaged executable contains the full
    # analyzer registry and that authenticated API requests work.
    $metadata = Invoke-RestMethod `
        -Uri "http://127.0.0.1:$($discovery.port)/api/rules/metadata" `
        -Headers $headers `
        -TimeoutSec 15
    $canonicalRuleCount = [int]$metadata.summary.canonical_rule_count
    $discoveredRuleCount = [int]$metadata.summary.discovered_rule_count
    $internalAliasCount = [int]$metadata.summary.internal_alias_count
    if ($canonicalRuleCount -lt 300) {
        throw "Packaged backend loaded only $canonicalRuleCount canonical rules; expected the complete registry."
    }
    if ($discoveredRuleCount -ne ($canonicalRuleCount + $internalAliasCount)) {
        throw "Packaged rule registry is inconsistent: discovered=$discoveredRuleCount canonical=$canonicalRuleCount aliases=$internalAliasCount."
    }
    Write-Host "[BPD] Packaged analyzer loaded $canonicalRuleCount canonical rules." -ForegroundColor Green
}
finally {
    if ($process -and -not $process.HasExited) {
        Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
    }
    if ($null -eq $previousAppData) {
        Remove-Item Env:BPD_APP_DATA_DIR -ErrorAction SilentlyContinue
    }
    else {
        $env:BPD_APP_DATA_DIR = $previousAppData
    }
    if (Test-Path -LiteralPath $smokeRoot) {
        Remove-Item -LiteralPath $smokeRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
}

function Invoke-Test {
    param(
        [string[]]$TestArgs
    )
    $repoRoot = $PSScriptRoot
    $backendPython = Join-Path $repoRoot "backend\.venv\Scripts\python.exe"
    if (-not (Test-Path $backendPython)) {
        Write-Host "[INFO] Backend virtual environment missing. Running setup..."
        Invoke-Setup -SkipNode
    }
    Write-Host "[INFO] Running backend tests..."
    if ($TestArgs -and $TestArgs.Count -gt 0) {
        & $backendPython -m pytest @TestArgs
    } else {
        & $backendPython -m pytest backend/tests -q
    }
    if ($LASTEXITCODE -ne 0) {
        throw "Backend tests failed with exit code $LASTEXITCODE."
    }
    Write-Host "[OK] Backend tests passed." -ForegroundColor Green
}

switch ($Command) {
    "setup" {
        Invoke-Setup -SkipPython:$SkipPython -SkipNode:$SkipNode -IncludeMcp:$IncludeMcp -Quiet:$Quiet
    }
    "start" {
        $startPort = if ($BackendPort -gt 0) { $BackendPort } elseif ($Mode -eq "web") { 8000 } else { 0 }
        Invoke-Start -Mode $Mode -SkipSetup:$SkipSetup -CleanPorts:$CleanPorts -Check:$Check -BackendPort $startPort
    }
    "dev" {
        Invoke-Dev -SkipSidecarBuild:$SkipSidecarBuild
    }
    "web" {
        $webPort = if ($BackendPort -gt 0) { $BackendPort } else { 8000 }
        Invoke-Web -BackendPort $webPort -FrontendPort $FrontendPort -SkipInstall:$SkipInstall -CleanPorts:$CleanPorts
    }
    "run-all" {
        $fullPort = if ($BackendPort -gt 0) { $BackendPort } else { 50501 }
        Invoke-RunAll -SkipSidecarBuild:$SkipSidecarBuild -SkipMcp:$SkipMcp -NoWatch:$NoWatch -DiscoveryWaitSeconds $DiscoveryWaitSeconds -StatusIntervalSeconds $StatusIntervalSeconds -BackendPort $fullPort -RestartMcp:$RestartMcp -AutoRestart:$AutoRestart -CleanPorts:$CleanPorts -SkipInstall:$SkipInstall -McpMaxRapidRestarts $McpMaxRapidRestarts -McpRapidExitSeconds $McpRapidExitSeconds -McpWorkspaceRoot $McpWorkspaceRoot
    }
    "build-sidecar" {
        Invoke-BuildSidecar -SkipSetup:$SkipSetup -SkipDependencyInstall:$SkipDependencyInstall
    }
    "build-desktop" { Invoke-BuildWindows -SkipSetup:$SkipSetup -SkipDependencyInstall:$SkipDependencyInstall }
    "build-windows" { Invoke-BuildWindows -SkipSetup:$SkipSetup -SkipDependencyInstall:$SkipDependencyInstall }
    "smoke-packaged-backend" { Invoke-SmokePackagedBackend -SidecarPath $SidecarPath -TimeoutSeconds $TimeoutSeconds }
    "smoke" { Invoke-SmokePackagedBackend -SidecarPath $SidecarPath -TimeoutSeconds $TimeoutSeconds }
    "test" { Invoke-Test -TestArgs $RemainingArgs }
    default { throw "Unknown command: $Command" }
}

exit 0
