# Windows Detection Lab Alert Report

> Synthetic lab data. No real failed sign-ins, administrator changes, or suspicious commands were generated on this computer.

Generated: 2026-08-09 15:17:55 -04:00

| Detection | Severity | Time (UTC) | Account | Source | Reason |
| --- | --- | --- | --- | --- | --- |
| DET-01 | Medium | 2026-08-09T10:08:00.0000000Z | lab-analyst | 203.0.113.25 | 5 failed sign-ins for the same account and source in 10 minutes. |
| DET-03 | High | 2026-08-09T10:20:00.0000000Z | system-admin | Windows Security log | Account 'lab-support' was added to the local Administrators group. |
| DET-02 | High | 2026-08-09T10:31:00.0000000Z | lab-user | PowerShell Operational log | PowerShell script-block logging matched suspicious pattern: -EncodedCommand. |
| DET-02 | High | 2026-08-09T10:32:00.0000000Z | lab-user | PowerShell Operational log | PowerShell script-block logging matched suspicious pattern: Invoke-Expression. |

## Recommended First Responses

- **DET-01:** Confirm whether the account owner recognizes the activity, review source reputation, and consider temporary rate limiting or account protection.
- **DET-03:** Confirm the change ticket and business owner; remove unauthorized membership and investigate the initiating account.
- **DET-02:** Review the full script block, parent process, user context, and related endpoint activity before containment.
- **DET-02:** Review the full script block, parent process, user context, and related endpoint activity before containment.
