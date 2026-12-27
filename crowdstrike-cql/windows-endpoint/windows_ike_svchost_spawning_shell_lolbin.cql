// Description: Detects svchost.exe (IKEEXT) spawning command/script interpreters indicative of IKE RCE post-exploitation (CVE-2026-33824).
// CVE: CVE-2026-33824
// Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-33824
// MITRE ATT&CK: T1190, T1133, T1059
// Severity: CRITICAL

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^svchost\.exe$/i
| CommandLine=*
| ImageFileName=/(cmd|powershell|pwsh|wscript|cscript|rundll32|certutil)\.exe$/i
| ParentCommandLine=/IKEEXT/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
