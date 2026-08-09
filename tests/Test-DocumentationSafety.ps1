$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $PSScriptRoot
$gitignorePath = Join-Path $projectRoot '.gitignore'
$readmePath = Join-Path $projectRoot 'README.md'

if (-not (Test-Path -LiteralPath $gitignorePath)) { throw '.gitignore was not found.' }
if (-not (Test-Path -LiteralPath $readmePath)) { throw 'README.md was not found.' }

$ignored = Get-Content -LiteralPath $gitignorePath
if ($ignored -notcontains 'data/private/') { throw 'Private local log data is not ignored.' }
if ($ignored -notcontains 'evidence/private/') { throw 'Private screenshots are not ignored.' }
if ((Get-Content -LiteralPath $readmePath -Raw) -notmatch 'Synthetic') { throw 'README must disclose synthetic lab data.' }

Write-Host 'PASS: Documentation includes synthetic-data disclosure and private data guardrails.' -ForegroundColor Green
