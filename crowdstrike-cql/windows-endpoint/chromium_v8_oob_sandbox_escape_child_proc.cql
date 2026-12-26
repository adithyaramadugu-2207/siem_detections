// Description: Detects Chromium-based browsers spawning unexpected command/script interpreters indicative of V8 sandbox escape (CVE-2026-11645).
// CVE: CVE-2026-11645
// Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-11645
// MITRE ATT&CK: T1189, T1203
// Severity: CRITICAL

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(chrome|msedge|brave)(\.exe)?$/i
| ImageFileName=/(cmd\.exe|powershell\.exe|pwsh\.exe|mshta\.exe|rundll32\.exe|wscript\.exe|sh|bash|curl)$/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
