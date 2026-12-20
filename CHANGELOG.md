# Changelog

All notable changes to WinAudit Pure PowerShell are documented here.

## [1.3.0] - 2026-12-20

### Added

- NTLM hardening checks: `LmCompatibilityLevel`, `RestrictSendingNTLMTraffic`,
  and `NtlmMinClientSec`/`NtlmMinServerSec` indicators.
- Credential Guard configuration indicator (`LsaCfgFlags`).
- Virtualization Based Security and HVCI / memory integrity indicators.
- LLMNR policy check with three-state result (disabled / enabled / not
  configured, reported as `Unknown` when unconfigured).
- AutoLogon (`AutoAdminLogon`) check; stored credential values are never read,
  only presence is reported.
- Guest account status check.
- Pending reboot indicators (CBS, PendingFileRenameOperations, Windows Update).
- WinRM service state and listener key inventory.
- Point and Print driver installation restriction and Print Spooler state.
- Startup folder inventory (user and common startup, file metadata only).
- Scheduled task inventory (counts and `RunLevel Highest`; task XML and
  embedded secrets are not read).
- New `-IncludeCsv` switch to export findings to CSV next to JSON and HTML.

## [1.2.0] - baseline

- Standalone, read-only audit using only built-in PowerShell cmdlets, CIM/WMI,
  registry and .NET security APIs; no external executables.
- System/hardware inventory, Secure Boot, TPM, BitLocker.
- Defender status, tamper protection, ASR rules and exclusions.
- Firewall profiles and inbound rule review, SMBv1/signing/shares, RDP/NLA,
  LLMNR-adjacent network exposure checks.
- UAC, AlwaysInstallElevated, WDigest, LSA Protection, local password policy.
- AppLocker effective policy and AuditOnly detection.
- Unattended files, potential secret files and Wi-Fi profile metadata (no
  secret values collected).
- Local administrators/users, service binary signature status, PowerShell
  posture, persistence locations, event log signal counts.
- Optional GPO collection through the already installed GroupPolicy module.
- Baseline comparison against a previous JSON report.
- JSON and interactive HTML reporting (Dutch findings).

[Unreleased]: https://github.com/administratorlogin/Winaudit_ps1
[1.3.0]: https://github.com/administratorlogin/Winaudit_ps1
[1.2.0]: https://github.com/administratorlogin/Winaudit_ps1
