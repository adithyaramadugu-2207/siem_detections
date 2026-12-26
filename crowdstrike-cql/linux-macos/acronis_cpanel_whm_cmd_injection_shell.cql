// Description: Acronis or cPanel process launches an interpreter or transfer tool with command markers. Check the child arguments for account discovery, shadow file access, permission changes, transfer tools or encoding.
// CVE: CVE-2026-152070, CVE-2026-152079
// Rule name: Acronis or cPanel process launches an interpreter or transfer tool with command markers
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux or macOS
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, event_platform, ParentBaseFileName, ImageFileName, CommandLine, @timestamp, cid, ComputerName, UserName
// Related YARA-L rule: acronis_backup_or_cpanel_whm_processes_spawning_shells_or_download_utilities
// Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-152070
// Original tags: T1068, T1059
// Severity: CRITICAL
// MITRE ATT&CK: T1059
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| event_platform=Lin
| ParentBaseFileName=/(acronis|cpsrvd|whostmgr|cpanel)/i
| ImageFileName=/(sh|bash|python3?|perl|curl|wget)$/i
| CommandLine=/(id|whoami|shadow|chmod|curl|wget|base64)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
