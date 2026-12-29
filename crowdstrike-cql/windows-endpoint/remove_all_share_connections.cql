// Description: Net requests unattended removal of all network connections.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1070.005
// Technique scope: Network Share Connection Removal (Direct)
// Rule name: Net requests unattended removal of all network connections
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: net_requests_unattended_removal_of_all_network_connections
// Severity: MEDIUM
// Rationale: Bulk disconnection can remove evidence of remote share use.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Exclude managed logoff scripts and confirm recent share access.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)net\.exe$/i
| CommandLine=/\s+use\s+/i
| CommandLine=/\s+\*\s+/i
| CommandLine=/\/delete/i
| CommandLine=/\/y/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
