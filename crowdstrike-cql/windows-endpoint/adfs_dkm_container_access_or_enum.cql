// Description: Detects Event 4662 access or CLI/PowerShell enumeration of the AD FS DKM container (CVE-2026-56155).
// CVE: CVE-2026-56155
// Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-56155
// Original tags: T1068, T1552, T1550
// Severity: CRITICAL
// MITRE ATT&CK: Unmapped
// Enterprise visibility: Context

#event_simpleName=ProcessRollup2
| ImageFileName=/(powershell|pwsh|cmd|ldifde|dsquery)\.exe$/i
| CommandLine=/(CN=ADFS|EncryptedPfx|Program Data.*ADFS|Get-AdfsCertificate)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
