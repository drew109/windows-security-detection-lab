# Windows Security Detection Lab Design

## Goal

Build a lightweight, local Windows detection-engineering portfolio project that demonstrates how a SOC analyst turns event data into alerts and a short investigation report.

## Constraints

- Run on Drew's Windows laptop without Docker, virtual machines, Wazuh, or Splunk.
- Use real local PowerShell Operational log data where it is available.
- Use clearly labeled synthetic Windows Security events for scenarios that should not be generated on the real computer.
- Test only local data and do not change account privileges, passwords, or audit policy settings.
- Keep all project artifacts in one Desktop folder for easy removal.

## Project Structure

- `data/`: Synthetic normalized event data and copied local PowerShell events.
- `detections/`: Three PowerShell detection scripts.
- `output/`: Generated alerts in CSV and Markdown formats.
- `evidence/`: Sanitized screenshots of detections and results.
- `report/`: Incident-style alert report and remediation notes.
- `README.md`: GitHub overview, scope, methods, evidence, and skills demonstrated.

## Detections

| ID | Detection | Event Source | Alert Condition | Analyst Value |
| --- | --- | --- | --- | --- |
| DET-01 | Failed-login burst | Synthetic Security event `4625` | Five or more failures for the same account in 10 minutes | Potential password guessing or brute force |
| DET-02 | Suspicious PowerShell | Local PowerShell Operational event `4104` plus safe sample events | Command text matches a defined suspicious pattern | Potential command execution or malicious scripting |
| DET-03 | New local administrator | Synthetic Security event `4732` | An account is added to the local Administrators group | Potential privilege escalation or persistence |

## Data Flow

1. Export available local PowerShell events into a safe project data file.
2. Store synthetic event samples as clearly labeled JSON files.
3. Run each detection script against the relevant data.
4. Generate normalized alert records containing time, user, source, severity, reason, and recommended first response.
5. Produce a Markdown alert report and capture safe evidence screenshots.

## Success Criteria

- Each detection runs locally and produces at least one alert from safe lab data.
- The alert report explains what happened, why it matters, and what an analyst should check next.
- GitHub contains no personal log details, tokens, credentials, or raw local data.
- The final README lets a recruiter understand the lab in under two minutes.
