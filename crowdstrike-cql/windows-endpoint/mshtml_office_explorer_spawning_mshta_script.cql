// Description: Detects Office apps or explorer.exe spawning mshta.exe or script interpreters indicative of MSHTML bypass (CVE-2026-21513).
// CVE: CVE-2026-21513
// Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-21513
// MITRE ATT&CK: T1566, T1211, T1204
// Severity: CRITICAL

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook|explorer)\.exe$/i
| ImageFileName=/(mshta|powershell|pwsh|cmd|wscript|cscript|rundll32)\.exe$/i
| CommandLine=/(http|https|\.hta|javascript:|vbscript:|-enc)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
