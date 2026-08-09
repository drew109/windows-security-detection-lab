function New-DetectionAlert {
    param(
        [string]$DetectionId,
        [string]$Severity,
        [datetime]$TimeCreated,
        [string]$Account,
        [string]$Source,
        [string]$Reason,
        [string]$RecommendedResponse,
        [bool]$IsSynthetic
    )

    [pscustomobject]@{
        DetectionId = $DetectionId
        Severity = $Severity
        TimeCreated = $TimeCreated.ToUniversalTime().ToString('o')
        Account = $Account
        Source = $Source
        Reason = $Reason
        RecommendedResponse = $RecommendedResponse
        IsSynthetic = $IsSynthetic
    }
}

function Get-FailedLoginBurstAlerts {
    param(
        [Parameter(Mandatory)]
        [object[]]$Events,
        [int]$Threshold = 5,
        [int]$WindowMinutes = 10
    )

    $failedLogins = $Events | Where-Object { $_.EventId -eq 4625 }
    foreach ($group in ($failedLogins | Group-Object Account, SourceIp)) {
        $ordered = @($group.Group | Sort-Object { [datetime]$_.TimeCreated })
        if ($ordered.Count -lt $Threshold) {
            continue
        }

        $firstTime = [datetime]$ordered[0].TimeCreated
        $lastTime = [datetime]$ordered[$ordered.Count - 1].TimeCreated
        if (($lastTime - $firstTime).TotalMinutes -gt $WindowMinutes) {
            continue
        }

        $sample = $ordered[0]
        New-DetectionAlert -DetectionId 'DET-01' -Severity 'Medium' -TimeCreated $lastTime -Account $sample.Account -Source $sample.SourceIp -Reason "$($ordered.Count) failed sign-ins for the same account and source in $WindowMinutes minutes." -RecommendedResponse 'Confirm whether the account owner recognizes the activity, review source reputation, and consider temporary rate limiting or account protection.' -IsSynthetic ([bool]$sample.IsSynthetic)
    }
}

function Get-SuspiciousPowerShellAlerts {
    param(
        [Parameter(Mandatory)]
        [object[]]$Events
    )

    $pattern = '(?i)-EncodedCommand|Invoke-Expression|DownloadString'
    foreach ($event in ($Events | Where-Object { $_.EventId -eq 4104 })) {
        if ([string]$event.CommandLine -notmatch $pattern) {
            continue
        }

        $match = [regex]::Match([string]$event.CommandLine, $pattern).Value
        New-DetectionAlert -DetectionId 'DET-02' -Severity 'High' -TimeCreated ([datetime]$event.TimeCreated) -Account $event.Account -Source 'PowerShell Operational log' -Reason "PowerShell script-block logging matched suspicious pattern: $match." -RecommendedResponse 'Review the full script block, parent process, user context, and related endpoint activity before containment.' -IsSynthetic ([bool]$event.IsSynthetic)
    }
}

function Get-NewLocalAdminAlerts {
    param(
        [Parameter(Mandatory)]
        [object[]]$Events
    )

    foreach ($event in ($Events | Where-Object { $_.EventId -eq 4732 -and $_.Group -eq 'Administrators' })) {
        New-DetectionAlert -DetectionId 'DET-03' -Severity 'High' -TimeCreated ([datetime]$event.TimeCreated) -Account $event.Account -Source 'Windows Security log' -Reason "Account '$($event.Member)' was added to the local Administrators group." -RecommendedResponse 'Confirm the change ticket and business owner; remove unauthorized membership and investigate the initiating account.' -IsSynthetic ([bool]$event.IsSynthetic)
    }
}

Export-ModuleMember -Function Get-FailedLoginBurstAlerts, Get-SuspiciousPowerShellAlerts, Get-NewLocalAdminAlerts
