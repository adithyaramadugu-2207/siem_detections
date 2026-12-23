// Description: Net requests unattended removal of all network connections.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Bulk disconnection can remove evidence of remote share use.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Exclude managed logoff scripts and confirm recent share access.
// MITRE ATT&CK: T1070.005
// Enterprise visibility: Direct
// Related YARA-L rule: p2_remove_all_share_connections

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)net\.exe$/i
| CommandLine=/\s+use\s+/i
| CommandLine=/\s+\*\s+/i
| CommandLine=/\/delete/i
| CommandLine=/\/y/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
