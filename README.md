# Windows Security Baseline Checker

A read-only PowerShell checker for a small set of defensive Windows endpoint
controls. It reports posture and remediation guidance; it does not change
system settings, install software, contact external services, or run intrusive
tests.

## Requirements and usage

- Windows 10/11 or Windows Server with Windows PowerShell 5.1 or PowerShell 7.
- Run from a PowerShell prompt. Administrator rights are not required, though
  some checks may be unavailable or incomplete without them.

```powershell
.\scripts\Test-WindowsSecurityBaseline.ps1
```

To also save the report as JSON, specify a destination file. This writes only
the report file; it does not change Windows configuration.

```powershell
.\scripts\Test-WindowsSecurityBaseline.ps1 -OutputPath .\baseline-report.json
```

For logon IP comparison, provide the addresses or CIDR ranges that are expected
for this device. Put one IPv4/IPv6 address or CIDR range per line in a local
text file:

```powershell
$trustedRanges = Get-Content .\trusted-ip-ranges.txt
.\scripts\Test-WindowsSecurityBaseline.ps1 -LookbackDays 7 `
  -TrustedIpRanges $trustedRanges -OutputPath .\baseline-report.json
.\scripts\New-WindowsSecurityRecommendations.ps1 `
  -InputReportPath .\baseline-report.json `
  -OutputPath .\security-recommendations.md
```

Without trusted ranges, the checker summarizes observed IPs but marks the
comparison **Not Assessed** rather than treating every source as suspicious.

The checks cover Microsoft Defender Antivirus state, Windows Firewall profiles,
BitLocker protection of the system drive, User Account Control, Remote Desktop,
Secure Boot, and success/failure audit coverage for logons, account lockouts,
user and group management, and audit-policy changes. It summarizes retained
Security events for logons, logoffs, explicit-credential use, privileged
logons, account and group changes, account lockouts, audit-policy changes,
system-time changes, and security-log clearing. The Markdown generator turns
baseline findings into suggested fixes, validation steps, and general
optimizations; it does not apply changes.

The recommendation generator is currently local and rules-based, not an LLM.
Its input is the baseline JSON and its output is a stable recommendation
structure (`Category`, `Priority`, `Title`, `Evidence`, `SuggestedAction`) that
can be consumed by a future model adapter. No findings or event data are sent
to an external service. A result of **Not Assessed** means the required command,
event data, trusted ranges, or permission was unavailable; it is not a pass.

## Severity and remediation

- **Critical / High** — address promptly; investigate the finding and follow
  your organization's approved change process.
- **Medium / Low** — review and remediate according to risk and policy.
- **Info** — status or guidance only; no failure is asserted.

Each failed check includes a suggested remediation. Treat suggestions as
guidance, verify applicability to the device and business requirements, and
make any changes separately through your normal administration process.

## Scope and limitations

This is a starter baseline, not a complete security audit, compliance
certification, or substitute for Microsoft security guidance and organizational
policy. It checks local configuration and locally retained event logs only; it
does not upload or look up IPs externally, perform geolocation or reputation
checks, or establish that an event is malicious. An IP outside your supplied
ranges is a discrepancy to investigate, not proof of compromise. IP addresses
may be shared or change over time, and events without a usable source IP cannot
be compared. Log review is limited to the requested lookback and the most
recent 10,000 matching events; Security log and audit-policy access may require
elevated rights. The JSON and Markdown reports can include account names, IP
addresses, and event context, so store them appropriately.

The checker does not assess patch currency, third-party antivirus products,
identity or cloud controls, network exposure, application security, or whether
the operating system is currently supported. Unavailable checks and
platform-specific differences can affect coverage.

Run it only on devices you own or are authorized to administer. Review the
script before use in managed or production environments.
