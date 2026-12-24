// Description: Detects ONLYOFFICE Workspace / DocumentServer processes spawning unexpected shells or download utilities (CVE-2026-142119).
// CVE: CVE-2026-142119
// Rule name: ONLYOFFICE Workspace / DocumentServer processes spawning unexpected shells or download utilities
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux or macOS
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ParentBaseFileName, ImageFileName, @timestamp, cid, ComputerName, UserName, CommandLine
// Related YARA-L rule: onlyoffice_workspace_documentserver_processes_spawning_unexpected_shells_or_download_utilities
// Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-142119
// MITRE ATT&CK: T1190
// Enterprise visibility: Partial
// Severity: HIGH

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/(onlyoffice|documentserver|docservice)/i
| ImageFileName=/(sh|bash|cmd\.exe|powershell\.exe|pwsh\.exe|curl|wget)$/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
