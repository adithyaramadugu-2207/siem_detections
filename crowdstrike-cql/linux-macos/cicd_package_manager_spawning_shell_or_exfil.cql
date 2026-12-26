// Description: Package manager or Node launches a shell or transfer tool with network or credential markers. Review the arguments and package lifecycle scripts for exposure of environment data.
// CVE: No specific CVE mapped
// Rule name: Package manager or Node launches a shell or transfer tool with network or credential markers
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux or macOS
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ParentBaseFileName, ImageFileName, CommandLine, @timestamp, cid, ComputerName, UserName
// Related YARA-L rule: package_tools_or_node_launching_shells_or_transfer_utilities_with_suspicious_arguments
// Severity: HIGH
// MITRE ATT&CK: T1195.001
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(npm|yarn|pnpm|pip|pip3|node)(\.exe)?$/i
| ImageFileName=/(sh|bash|cmd\.exe|powershell\.exe|pwsh\.exe|curl|wget)$/i
| CommandLine=/(http|https|env|token|secret|aws|ssh|base64)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
