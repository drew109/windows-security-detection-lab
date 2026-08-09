param(
    [string]$OutputPath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'output')
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $PSScriptRoot 'DetectionEngine.psm1') -Force

$securityEvents = Get-Content -LiteralPath (Join-Path $projectRoot 'data\sample-security-events.json') -Raw | ConvertFrom-Json
$powerShellEvents = Get-Content -LiteralPath (Join-Path $projectRoot 'data\sample-powershell-events.json') -Raw | ConvertFrom-Json

$alerts = @(
    Get-FailedLoginBurstAlerts -Events $securityEvents
    Get-SuspiciousPowerShellAlerts -Events $powerShellEvents
    Get-NewLocalAdminAlerts -Events $securityEvents
) | Sort-Object { [datetime]$_.TimeCreated }

New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
$csvPath = Join-Path $OutputPath 'detection-alerts.csv'
$markdownPath = Join-Path $OutputPath 'detection-alerts.md'

$alerts | Export-Csv -LiteralPath $csvPath -NoTypeInformation

$lines = @(
    '# Windows Detection Lab Alert Report',
    '',
    '> Synthetic lab data. No real failed sign-ins, administrator changes, or suspicious commands were generated on this computer.',
    '',
    "Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss K')",
    '',
    '| Detection | Severity | Time (UTC) | Account | Source | Reason |',
    '| --- | --- | --- | --- | --- | --- |'
)

foreach ($alert in $alerts) {
    $reason = $alert.Reason -replace '\|', '\\|'
    $lines += "| $($alert.DetectionId) | $($alert.Severity) | $($alert.TimeCreated) | $($alert.Account) | $($alert.Source) | $reason |"
}

$lines += @('', '## Recommended First Responses', '')
foreach ($alert in $alerts) {
    $lines += "- **$($alert.DetectionId):** $($alert.RecommendedResponse)"
}

Set-Content -LiteralPath $markdownPath -Value $lines -Encoding UTF8
Write-Host "Created $($alerts.Count) synthetic alerts." -ForegroundColor Green
Write-Host "CSV: $csvPath"
Write-Host "Report: $markdownPath"
