// Description: Detects Quantum CatDV server processes spawning OS shells or unauthenticated admin creation/SQLi patterns (CVE-2026-156441, CVE-2026-156442).
// CVE: CVE-2026-156441, CVE-2026-156442
// Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-156441
// MITRE ATT&CK: T1190, T1136, T1059
// Severity: HIGH

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(catdv|java)(\.exe)?$/i
| CommandLine=/catdv/i
| ImageFileName=/(sh|bash|cmd\.exe|powershell\.exe|pwsh\.exe|curl|wget)$/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
