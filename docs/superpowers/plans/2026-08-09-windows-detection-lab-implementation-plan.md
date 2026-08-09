# Windows Security Detection Lab Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a lightweight local detection-engineering lab that generates three SOC-style Windows security alerts from safe sample data and optional local PowerShell logs.

**Architecture:** PowerShell scripts read normalized JSON event records, apply one focused detection function per scenario, and write a combined CSV and Markdown alert report. Synthetic data produces predictable alerts without changing local accounts or audit settings; a separate export script can safely copy local PowerShell Operational events into a private, git-ignored folder.

**Tech Stack:** Windows PowerShell 5.1+, Windows Event Log API (`Get-WinEvent`), JSON, CSV, Markdown, GitHub.

## Global Constraints

- Run without Docker, virtual machines, Wazuh, Splunk, or third-party PowerShell modules.
- Keep every artifact under `C:\Users\Drew\Desktop\Windows-Security-Detection-Lab`.
- Never create users, change group membership, change passwords, or change audit-policy settings.
- Use synthetic data for Security events `4625` and `4732`; label it clearly in files and reports.
- Read local data only from `Microsoft-Windows-PowerShell/Operational` when exporting real PowerShell events.
- Never publish raw local logs, usernames, machine names, tokens, or credentials.

---

### Task 1: Create Safe Event Data and Project Guardrails

**Files:**
- Create: `data/sample-security-events.json`
- Create: `data/sample-powershell-events.json`
- Create: `data/README.md`
- Create: `.gitignore`

**Interfaces:**
- Produces: JSON arrays whose records contain `TimeCreated`, `EventId`, `Account`, `SourceIp`, `CommandLine`, `Group`, `Member`, and `IsSynthetic` fields.
- Consumed by: `detections/DetectionEngine.psm1`.

- [ ] **Step 1: Write data-shape validation test**

```powershell
$securityEvents = Get-Content "$PSScriptRoot/../data/sample-security-events.json" -Raw | ConvertFrom-Json
$securityEvents | ForEach-Object {
    if ($null -eq $_.TimeCreated -or $null -eq $_.EventId -or $_.IsSynthetic -ne $true) {
        throw "Security sample event is missing required fields."
    }
}
```

- [ ] **Step 2: Run the validation before sample files exist**

Run: `powershell -ExecutionPolicy Bypass -File tests/Test-DetectionData.ps1`

Expected: failure because the data files do not yet exist.

- [ ] **Step 3: Add synthetic event records**

Use five event `4625` records for account `lab-analyst` from `203.0.113.25` inside ten minutes, one event `4732` record adding `lab-support` to `Administrators`, and PowerShell `4104` records containing one benign command and two safe suspicious-pattern strings. Set `IsSynthetic` to `true` on every sample event.

- [ ] **Step 4: Add data safety documentation**

Document that sample events are synthetic, that `203.0.113.25` is a documentation-only test address, and that `data/private/` is excluded from GitHub.

- [ ] **Step 5: Re-run data validation**

Run: `powershell -ExecutionPolicy Bypass -File tests/Test-DetectionData.ps1`

Expected: pass with all sample records present and labeled synthetic.

- [ ] **Step 6: Commit**

```powershell
git add data .gitignore tests/Test-DetectionData.ps1
git commit -m "Add safe Windows security event samples"
```

### Task 2: Implement Detection Functions

**Files:**
- Create: `detections/DetectionEngine.psm1`
- Create: `tests/Test-DetectionEngine.ps1`

**Interfaces:**
- Consumes: Arrays of normalized event objects.
- Produces: `[pscustomobject]` alert objects with `DetectionId`, `Severity`, `TimeCreated`, `Account`, `Source`, `Reason`, `RecommendedResponse`, and `IsSynthetic`.
- Exports: `Get-FailedLoginBurstAlerts`, `Get-SuspiciousPowerShellAlerts`, and `Get-NewLocalAdminAlerts`.

- [ ] **Step 1: Write failing detection tests**

```powershell
Import-Module "$PSScriptRoot/../detections/DetectionEngine.psm1" -Force
$securityEvents = Get-Content "$PSScriptRoot/../data/sample-security-events.json" -Raw | ConvertFrom-Json
$powerShellEvents = Get-Content "$PSScriptRoot/../data/sample-powershell-events.json" -Raw | ConvertFrom-Json

if ((Get-FailedLoginBurstAlerts -Events $securityEvents).Count -ne 1) { throw "DET-01 did not create one alert." }
if ((Get-SuspiciousPowerShellAlerts -Events $powerShellEvents).Count -ne 2) { throw "DET-02 did not create two alerts." }
if ((Get-NewLocalAdminAlerts -Events $securityEvents).Count -ne 1) { throw "DET-03 did not create one alert." }
```

- [ ] **Step 2: Run tests before the module exists**

Run: `powershell -ExecutionPolicy Bypass -File tests/Test-DetectionEngine.ps1`

Expected: failure because `DetectionEngine.psm1` does not exist.

- [ ] **Step 3: Implement DET-01**

Create `Get-FailedLoginBurstAlerts -Events <object[]> -Threshold <int> -WindowMinutes <int>`. Filter event ID `4625`, group by `Account` and `SourceIp`, alert when a group has at least five events inside ten minutes, and label the result `DET-01` with severity `Medium`.

- [ ] **Step 4: Implement DET-02**

Create `Get-SuspiciousPowerShellAlerts -Events <object[]>`. Filter event ID `4104` and match only the safe strings `-EncodedCommand`, `Invoke-Expression`, or `DownloadString` in `CommandLine`. Label results `DET-02` with severity `High`.

- [ ] **Step 5: Implement DET-03**

Create `Get-NewLocalAdminAlerts -Events <object[]>`. Filter event ID `4732` where `Group` equals `Administrators`. Label results `DET-03` with severity `High`.

- [ ] **Step 6: Run detection tests**

Run: `powershell -ExecutionPolicy Bypass -File tests/Test-DetectionEngine.ps1`

Expected: pass with one `DET-01`, two `DET-02`, and one `DET-03` alert.

- [ ] **Step 7: Commit**

```powershell
git add detections/DetectionEngine.psm1 tests/Test-DetectionEngine.ps1
git commit -m "Add Windows event detection rules"
```

### Task 3: Create the Runner, Reports, and Optional Local Export

**Files:**
- Create: `detections/Invoke-DetectionLab.ps1`
- Create: `detections/Export-LocalPowerShellEvents.ps1`
- Create: `output/.gitkeep`
- Create: `report/alert-report.md`

**Interfaces:**
- Consumes: sample JSON files and exported private PowerShell data when supplied.
- Produces: `output/detection-alerts.csv`, `output/detection-alerts.md`, and `report/alert-report.md`.

- [ ] **Step 1: Write a failing runner test**

```powershell
& "$PSScriptRoot/../detections/Invoke-DetectionLab.ps1" -OutputPath "$PSScriptRoot/../output"
if (-not (Test-Path "$PSScriptRoot/../output/detection-alerts.csv")) { throw "CSV output was not created." }
if (-not (Test-Path "$PSScriptRoot/../output/detection-alerts.md")) { throw "Markdown output was not created." }
```

- [ ] **Step 2: Run the runner test before the script exists**

Run: `powershell -ExecutionPolicy Bypass -File tests/Test-DetectionRunner.ps1`

Expected: failure because `Invoke-DetectionLab.ps1` does not exist.

- [ ] **Step 3: Implement the runner**

Import `DetectionEngine.psm1`, load sample JSON, run all three functions, sort alerts by time, and export safe alert fields to CSV and Markdown. Put the string `Synthetic lab data` in each report header.

- [ ] **Step 4: Implement the optional local exporter**

Use `Get-WinEvent -LogName 'Microsoft-Windows-PowerShell/Operational' -MaxEvents 100`, retain only event ID `4104`, replace account and machine fields with `REDACTED`, and write to `data/private/local-powershell-events.json`.

- [ ] **Step 5: Run the runner test**

Run: `powershell -ExecutionPolicy Bypass -File tests/Test-DetectionRunner.ps1`

Expected: pass with four alerts and both output files present.

- [ ] **Step 6: Inspect generated report**

Run: `Get-Content output/detection-alerts.md`

Expected: a readable table identifying DET-01, DET-02, and DET-03 with response guidance.

- [ ] **Step 7: Commit**

```powershell
git add detections output report tests/Test-DetectionRunner.ps1
git commit -m "Add detection runner and alert report"
```

### Task 4: Prepare Portfolio Documentation and GitHub Safety

**Files:**
- Create: `README.md`
- Create: `evidence/README.md`
- Modify: `.gitignore`

**Interfaces:**
- Consumes: generated alert summary and evidence screenshots.
- Produces: a GitHub-ready project overview that links to the alert report and excludes local data.

- [ ] **Step 1: Write a failing documentation safety test**

```powershell
$ignored = Get-Content "$PSScriptRoot/../.gitignore"
if ($ignored -notcontains 'data/private/') { throw "Private log data is not ignored." }
if ($ignored -notcontains 'evidence/private/') { throw "Private screenshots are not ignored." }
```

- [ ] **Step 2: Add README sections**

Document the local-only scope, three detections, synthetic-data limitation, alert outputs, skills demonstrated, and the screenshot checklist. Do not include any raw local log excerpts.

- [ ] **Step 3: Re-run documentation safety test**

Run: `powershell -ExecutionPolicy Bypass -File tests/Test-DocumentationSafety.ps1`

Expected: pass with private directories ignored.

- [ ] **Step 4: Commit**

```powershell
git add README.md evidence/README.md .gitignore tests/Test-DocumentationSafety.ps1
git commit -m "Document Windows detection lab"
```

## Plan Self-Review

- Spec coverage: Tasks 1-4 cover safe sample data, optional local PowerShell export, all three detections, reports, evidence handling, and GitHub documentation.
- Placeholder scan: No unresolved implementation instructions or undefined file paths remain.
- Interface consistency: Each detection returns the same normalized alert shape, which the runner exports to CSV and Markdown.
