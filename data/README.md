# Lab Data

`sample-security-events.json` and `sample-powershell-events.json` are synthetic lab records. They are not copied from a real login attempt, account change, or malicious command.

- Event `4625`: failed sign-in record used for a password-guessing detection.
- Event `4104`: PowerShell script-block record used for suspicious-command detection.
- Event `4732`: local group-membership change used for administrator-addition detection.

The addresses `203.0.113.25` and `198.51.100.12` are documentation-only test addresses. Any exported local logs belong in `data/private/`, which is ignored by Git.
