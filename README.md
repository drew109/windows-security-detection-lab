# Windows Security Detection Lab

## Overview

This project is a lightweight, local detection-engineering lab that demonstrates how a SOC analyst turns Windows event records into triage-ready alerts. It uses safe synthetic data for scenarios that should not be generated on a personal computer and supports a private, read-only export of local PowerShell Operational events.

## Environment

- **Platform:** Windows
- **Language:** PowerShell 5.1+
- **Data sources:** Synthetic Windows Security and PowerShell events; optional local PowerShell Operational log export
- **Scope:** Local project data only
- **Tools:** PowerShell, Windows Event Log API, JSON, CSV, Markdown, Git

No real failed-login bursts, account-privilege changes, or suspicious commands were generated on the computer.

## Detections

| Detection | Event ID | MITRE ATT&CK mapping | Logic | Severity | Analyst Question |
| --- | --- | --- | --- | --- | --- |
| DET-01: Failed-login burst | `4625` | T1110.001 - Password Guessing | Five or more failures for the same account and source within 10 minutes | Medium | Is this password guessing or an expected user issue? |
| DET-02: Suspicious PowerShell | `4104` | T1059.001 - PowerShell | Script-block text contains a defined suspicious pattern | High | What ran, who launched it, and what happened next? |
| DET-03: New local administrator | `4732` | T1098.007 - Additional Local or Domain Groups | Account added to the local Administrators group | High | Was this change approved and necessary? |

## Run the Lab

```powershell
cd $HOME\Desktop\Windows-Security-Detection-Lab
.\detections\Invoke-DetectionLab.ps1
```

The runner writes:

- `output/detection-alerts.csv`
- `output/detection-alerts.md`

Run tests:

```powershell
.\tests\Test-DetectionData.ps1
.\tests\Test-DetectionEngine.ps1
.\tests\Test-DetectionRunner.ps1
.\tests\Test-DocumentationSafety.ps1
```

## Optional Local PowerShell Export

The command below reads the local PowerShell Operational log and writes event `4104` records to `data/private/`. That folder is ignored by Git and should not be uploaded.

```powershell
.\detections\Export-LocalPowerShellEvents.ps1
```

## Alert Results

The included synthetic data creates four alerts:

- One `DET-01` failed-login burst
- Two `DET-02` suspicious PowerShell alerts
- One `DET-03` local-administrator-change alert

Read the analyst report: [report/alert-report.md](report/alert-report.md). View the generated alert table: [output/detection-alerts.md](output/detection-alerts.md).

## Skills Demonstrated

- Windows event-log analysis
- SOC alert triage
- PowerShell scripting
- Detection engineering
- Authentication and privilege-change monitoring
- Suspicious-command detection
- Alert reporting and remediation writing
- Safe handling of local telemetry

## Evidence

All checks pass against safe synthetic data, and the runner produces four triage-ready alerts.

![PowerShell test run showing detection checks, synthetic-data disclosure, and generated alerts](evidence/detection-lab-results.png)

See [evidence/README.md](evidence/README.md) for the safe screenshot checklist. Public evidence must never include raw local event details, account names, machine names, tokens, or credentials.

## Project Structure

- `data/` - Synthetic event records and data documentation
- `detections/` - Detection engine, runner, and optional local exporter
- `tests/` - Script validation tests
- `output/` - Generated synthetic alert artifacts
- `report/` - Analyst report
- `evidence/` - Sanitized screenshot guidance and public proof
