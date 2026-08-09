$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $PSScriptRoot
$files = @(
    (Join-Path $projectRoot 'data\sample-security-events.json'),
    (Join-Path $projectRoot 'data\sample-powershell-events.json')
)

foreach ($file in $files) {
    if (-not (Test-Path -LiteralPath $file)) {
        throw "Expected sample data file was not found: $file"
    }

    $events = Get-Content -LiteralPath $file -Raw | ConvertFrom-Json
    foreach ($event in $events) {
        if ([string]::IsNullOrWhiteSpace($event.TimeCreated) -or $null -eq $event.EventId -or $event.IsSynthetic -ne $true) {
            throw "Sample event in $file is missing TimeCreated, EventId, or IsSynthetic=true."
        }
    }
}

Write-Host 'PASS: Safe sample event data is present and labeled synthetic.' -ForegroundColor Green
