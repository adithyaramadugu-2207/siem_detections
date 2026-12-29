// Description: Acronis or cPanel process launches an interpreter or transfer tool with command markers. Check the child arguments for account discovery, shadow file access, permission changes, transfer tools or encoding.
// CVE: CVE-2026-152070, CVE-2026-152079
// MITRE ATT&CK: T1059
// Technique scope: Command and Scripting Interpreter (Partial)
// Rule name: Acronis or cPanel process launches an interpreter or transfer tool with command markers
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux or macOS
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, event_platform, ParentBaseFileName, ImageFileName, CommandLine, @timestamp, cid, ComputerName, UserName
// Related YARA-L rule: acronis_cpanel_child_command_markers
// Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-152070
// Original tags: T1068, T1059
// Severity: CRITICAL
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| event_platform=Lin
| ParentBaseFileName=/(acronis|cpsrvd|whostmgr|cpanel)/i
| ImageFileName=/(^|[\\\/])(sh|bash|dash|zsh|ksh|fish|python3?|perl|curl|wget)$/i
| CommandLine=/(id|whoami|shadow|chmod|curl|wget|base64)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
