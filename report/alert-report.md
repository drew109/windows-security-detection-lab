# Windows Security Detection Lab Report

## Scope and Data Handling

This assessment ran locally against safe synthetic event data. The project did not generate failed sign-ins, alter administrator membership, execute suspicious commands, or change Windows audit settings.

An optional export of local PowerShell Operational event `4104` records is stored in `data/private/` and excluded from Git.

## Alert Summary

| Detection | Severity | Result | Triage Focus |
| --- | --- | --- | --- |
| DET-01: Failed-login burst | Medium | One synthetic alert | Confirm account-owner activity and investigate the source address. |
| DET-02: Suspicious PowerShell | High | Two synthetic alerts | Review script text, parent process, user context, and follow-on activity. |
| DET-03: New local administrator | High | One synthetic alert | Validate the change ticket and remove unauthorized privileges. |

## DET-01: Failed-Login Burst

Five failed sign-ins for the same synthetic account and source occurred inside ten minutes. In a real environment, an analyst would determine whether this is a user error, password spraying, or targeted credential guessing. The first response is to verify user activity, review source reputation, and apply account protection if the activity is not authorized.

## DET-02: Suspicious PowerShell

The lab identified two safe sample script blocks containing suspicious PowerShell patterns. These patterns do not prove malicious behavior by themselves, but they justify investigation because PowerShell can be used for command execution and payload delivery. An analyst should review the complete script block, initiating process, user, host, and nearby endpoint events.

## DET-03: New Local Administrator

The lab identified a synthetic event showing an account added to the local Administrators group. Administrative group changes can be legitimate, but they can also provide persistence or elevated access. An analyst should confirm the request or change ticket, identify who initiated the action, and remove unauthorized membership.

## Lessons Learned

- Alerts need context; a single event is not automatically an incident.
- Detection logic should explain both why an event was flagged and what to investigate next.
- Synthetic data is useful for safely testing alert logic before connecting production telemetry.
- Local logs must be treated as sensitive and excluded from public repositories.
