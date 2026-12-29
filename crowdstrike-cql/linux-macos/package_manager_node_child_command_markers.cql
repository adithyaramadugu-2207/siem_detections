// Description: Package manager or Node launches a shell or transfer tool with network or credential markers. Review the arguments and package lifecycle scripts for exposure of environment data.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1195.001
// Technique scope: Compromise Software Dependencies and Development Tools (Partial)
// Rule name: Package manager or Node launches a shell or transfer tool with network or credential markers
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux or macOS
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ParentBaseFileName, ImageFileName, CommandLine, @timestamp, cid, ComputerName, UserName
// Related YARA-L rule: package_manager_node_child_command_markers
// Severity: HIGH
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(npm|yarn|pnpm|pip|pip3|node)(\.exe)?$/i
| ImageFileName=/(^|[\\\/])(sh|bash|dash|zsh|ksh|fish|cmd\.exe|powershell\.exe|pwsh\.exe|curl|wget)$/i
| CommandLine=/(http|https|env|token|secret|aws|ssh|base64)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
