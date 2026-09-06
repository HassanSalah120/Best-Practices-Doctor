param(
    [string]$SidecarPath = "tauri/src-tauri/binaries/python-backend-x86_64-pc-windows-msvc.exe",
    [int]$TimeoutSeconds = 45
)

$ErrorActionPreference = "Stop"
$repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\.."))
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
