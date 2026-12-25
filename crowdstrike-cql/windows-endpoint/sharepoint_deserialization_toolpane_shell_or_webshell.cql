// Description: Detects SharePoint IIS w3wp.exe spawning shells or writing webshells into SharePoint directories (CVE-2026-50522, CVE-2026-55040, CVE-2026-58644, CVE-2026-65660).
// CVE: CVE-2026-50522, CVE-2026-55040, CVE-2026-58644, CVE-2026-65660
// Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-50522
// MITRE ATT&CK: T1190, T1505, T1552
// Severity: CRITICAL

(#event_simpleName=ProcessRollup2 ParentBaseFileName=/^w3wp\.exe$/i ImageFileName=/(cmd|powershell|pwsh|wscript|cscript|certutil|rundll32)\.exe$/i)
OR
(#event_simpleName=/FileWritten$/ ParentBaseFileName=/^w3wp\.exe$/i TargetFileName=/(_layouts|inetpub|WebServerExtensions).*\.(aspx|ashx|asmx|dll|ps1)$/i)
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine, TargetFileName])
