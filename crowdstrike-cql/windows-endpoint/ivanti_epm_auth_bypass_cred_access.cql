// Description: Detects Ivanti EPM core server worker processes spawning shells or accessing sensitive credential material (CVE-2026-1603).
// CVE: CVE-2026-1603
// Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-1603
// MITRE ATT&CK: T1190, T1552
// Severity: CRITICAL

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/(LANDesk|Ivanti|EPM|w3wp\.exe)/i
| (ImageFileName=/(cmd|powershell|pwsh|reg|rundll32)\.exe$/i OR CommandLine=/(Credential|Vault|connectionStrings|LANDesk)/i)
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
