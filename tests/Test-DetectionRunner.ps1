$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $PSScriptRoot
$outputPath = Join-Path $projectRoot 'output'
$csvPath = Join-Path $outputPath 'detection-alerts.csv'
$markdownPath = Join-Path $outputPath 'detection-alerts.md'

& (Join-Path $projectRoot 'detections\Invoke-DetectionLab.ps1') -OutputPath $outputPath

if (-not (Test-Path -LiteralPath $csvPath)) { throw 'CSV output was not created.' }
if (-not (Test-Path -LiteralPath $markdownPath)) { throw 'Markdown output was not created.' }
if (@(Import-Csv -LiteralPath $csvPath).Count -ne 4) { throw 'Expected four generated alerts.' }
if ((Get-Content -LiteralPath $markdownPath -Raw) -notmatch 'Synthetic lab data') { throw 'Markdown output must disclose synthetic data.' }

Write-Host 'PASS: Detection runner created a safe CSV and Markdown report.' -ForegroundColor Green
