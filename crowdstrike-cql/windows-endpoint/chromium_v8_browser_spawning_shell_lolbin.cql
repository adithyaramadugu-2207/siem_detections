// Description: Detects Chromium-based browsers spawning command/script interpreters or LOLBins indicative of post-exploit sandbox escape (CVE-2026-85046).
// CVE: CVE-2026-85046
// Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-85046
// MITRE ATT&CK: T1203
// Enterprise visibility: Partial
// Severity: CRITICAL

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(chrome|msedge|brave)(\.exe)?$/i
| ImageFileName=/(cmd\.exe|powershell\.exe|pwsh\.exe|mshta\.exe|rundll32\.exe|wscript\.exe|sh|bash|curl)$/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
