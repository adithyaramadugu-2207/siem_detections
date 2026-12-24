// Description: Detects ONLYOFFICE Workspace / DocumentServer processes spawning unexpected shells or download utilities (CVE-2026-142119).
// CVE: CVE-2026-142119
// Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-142119
// MITRE ATT&CK: T1190
// Enterprise visibility: Partial
// Severity: HIGH

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/(onlyoffice|documentserver|docservice)/i
| ImageFileName=/(sh|bash|cmd\.exe|powershell\.exe|pwsh\.exe|curl|wget)$/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
