// Description: Detects Acronis Backup or cPanel/WHM processes spawning shells or download utilities (CVE-2026-152070, CVE-2026-152079).
// CVE: CVE-2026-152070, CVE-2026-152079
// Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-152070
// MITRE ATT&CK: T1068, T1059
// Severity: CRITICAL

#event_simpleName=ProcessRollup2
| event_platform=Lin
| ParentBaseFileName=/(acronis|cpsrvd|whostmgr|cpanel)/i
| ImageFileName=/(sh|bash|python3?|perl|curl|wget)$/i
| CommandLine=/(id|whoami|shadow|chmod|curl|wget|base64)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
