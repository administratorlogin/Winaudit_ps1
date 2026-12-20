# WinAudit Roadmap

WinAudit Pure PowerShell is a standalone, read-only Windows security audit.
This roadmap describes planned directions; items are not commitments and may
change based on user feedback.

## Guiding principles

- Remains **read-only**: no configuration changes, no remediation actions.
- No external executables (`auditpol.exe`, `netsh`, etc.) and no downloaded
  modules or compiled C# components.
- Never collects secret values (passwords, keys, key material, ticket data);
  presence and metadata only.
- Uses built-in PowerShell cmdlets, CIM/WMI, registry and .NET APIs; optional
  modules (e.g. GroupPolicy) are used only when already installed.
- Unavailable or unproven states are reported as `Unknown`, never as `Pass`.

## Near term (v1.3.x)

- Validate v1.3.0 on Windows editions and PowerShell 5.1 / 7.x; fix issues
  found during real-world runs.
- Add PSScriptAnalyzer and Pester tests, run in CI on every change.
- Small check refinements based on field feedback (thresholds, severities,
  evidence detail).

## Next (v1.4)

- **Native advanced audit policy provider**: replace the permanent `Unknown`
  result for `sec.audit-policy.effective` with a supported native API/CIM
  provider, still without `auditpol.exe`.
- **WDAC inventory**: collect Windows Defender Application Control policy
  state alongside the existing AppLocker checks.
- **RSoP depth**: per-setting LSDOU precedence insight for optional GPO
  collection (current RSoP XML is a report, not a precedence proof).
- **Effective access review**: evaluate effective NTFS permissions next to SMB
  share ACLs for share exposure findings.

## Later (v1.5+)

- Wider persistence coverage (additional autorun locations and WMI event
  subscription types), still metadata-only.
- Performance: parallel collection of independent checks for large
  inventories.
- Reporting: additional machine-readable exports for SIEM ingestion next to
  JSON, HTML and CSV.
- Broader platform coverage (Windows Server editions, domain-joined systems).

## Non-goals

- Running external executables or installing software/modules.
- Reading or exporting secret values.
- Automatic remediation or configuration changes; the audit stays read-only.
