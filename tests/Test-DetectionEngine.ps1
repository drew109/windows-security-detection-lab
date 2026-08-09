$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $projectRoot 'detections\DetectionEngine.psm1') -Force
$securityEvents = Get-Content -LiteralPath (Join-Path $projectRoot 'data\sample-security-events.json') -Raw | ConvertFrom-Json
$powerShellEvents = Get-Content -LiteralPath (Join-Path $projectRoot 'data\sample-powershell-events.json') -Raw | ConvertFrom-Json

$failedLoginAlerts = @(Get-FailedLoginBurstAlerts -Events $securityEvents)
$powerShellAlerts = @(Get-SuspiciousPowerShellAlerts -Events $powerShellEvents)
$adminAlerts = @(Get-NewLocalAdminAlerts -Events $securityEvents)

if ($failedLoginAlerts.Count -ne 1) { throw "DET-01 expected 1 alert but found $($failedLoginAlerts.Count)." }
if ($powerShellAlerts.Count -ne 2) { throw "DET-02 expected 2 alerts but found $($powerShellAlerts.Count)." }
if ($adminAlerts.Count -ne 1) { throw "DET-03 expected 1 alert but found $($adminAlerts.Count)." }
if (($failedLoginAlerts + $powerShellAlerts + $adminAlerts | Where-Object { $_.IsSynthetic -ne $true }).Count -ne 0) { throw 'All sample alerts must be labeled synthetic.' }

Write-Host 'PASS: DET-01, DET-02, and DET-03 produced the expected alerts.' -ForegroundColor Green
