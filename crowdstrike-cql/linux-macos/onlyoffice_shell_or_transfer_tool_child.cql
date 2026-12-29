// Description: ONLYOFFICE or DocumentServer process launches a shell or transfer utility. Review scheduled conversions and document processing jobs.
// CVE: CVE-2026-142119
// MITRE ATT&CK: T1190
// Technique scope: Exploit Public-Facing Application (Partial)
// Rule name: ONLYOFFICE or DocumentServer process launches a shell or transfer utility
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux or macOS
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ParentBaseFileName, ImageFileName, @timestamp, cid, ComputerName, UserName, CommandLine
// Related YARA-L rule: onlyoffice_shell_or_transfer_tool_child
// Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-142119
// Enterprise visibility: Partial
// Severity: HIGH

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/(onlyoffice|documentserver|docservice)/i
| ImageFileName=/(^|[\\\/])(sh|bash|dash|zsh|ksh|fish|cmd\.exe|powershell\.exe|pwsh\.exe|curl|wget)$/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
