// Description: Detects Event 4662 access or CLI/PowerShell enumeration of the AD FS DKM container (CVE-2026-56155).
// CVE: CVE-2026-56155
// MITRE ATT&CK: Unmapped
// Technique scope: Context only (no Enterprise technique assigned)
// Rule name: Event 4662 access or CLI/PowerShell enumeration of the AD FS DKM container
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, ComputerName, UserName, ParentBaseFileName
// Related YARA-L rule: event_4662_access_or_cli_powershell_enumeration_of_the_ad_fs_dkm_container
// Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-56155
// Original tags: T1068, T1552, T1550
// Severity: HIGH
// Enterprise visibility: Context
// Scope: Endpoint branch only. Send Security event 4662 to the SIEM.

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])(powershell|pwsh|cmd|ldifde|dsquery)\.exe$/i
| CommandLine=/(CN=ADFS|EncryptedPfx|Program Data.*ADFS|Get-AdfsCertificate)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
