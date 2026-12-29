// Description: Office requests network connections with numeric endpoints and process IDs.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1049
// Technique scope: System Network Connections Discovery (Direct)
// Rule name: Office requests network connections with numeric endpoints and process IDs
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_requests_network_connections_with_numeric_endpoints_and_process_ids
// Severity: MEDIUM
// Rationale: Socket inventory can guide follow-on activity.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Exclude documented network support add-ins.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)netstat\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+-ano/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
