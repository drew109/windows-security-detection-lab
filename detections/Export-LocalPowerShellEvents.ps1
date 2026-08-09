param(
    [int]$MaxEvents = 100
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$privateDataPath = Join-Path $projectRoot 'data\private'
$outputPath = Join-Path $privateDataPath 'local-powershell-events.json'

New-Item -ItemType Directory -Path $privateDataPath -Force | Out-Null
$events = Get-WinEvent -LogName 'Microsoft-Windows-PowerShell/Operational' -MaxEvents $MaxEvents -ErrorAction Stop |
    Where-Object { $_.Id -eq 4104 } |
    ForEach-Object {
        [pscustomobject]@{
            TimeCreated = $_.TimeCreated.ToUniversalTime().ToString('o')
            EventId = $_.Id
            Account = 'REDACTED'
            SourceIp = $null
            Group = $null
            Member = $null
            CommandLine = $_.Message
            IsSynthetic = $false
        }
    }

@($events) | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $outputPath -Encoding UTF8
Write-Host "Exported $(@($events).Count) local PowerShell event(s) to a private, git-ignored file." -ForegroundColor Green
