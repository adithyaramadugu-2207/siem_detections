// Description: Office requests network connections with numeric endpoints and process IDs.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Socket inventory can guide follow-on activity.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Exclude documented network support add-ins.
// MITRE ATT&CK: T1049
// Enterprise visibility: Direct
// Related YARA-L rule: p2_office_socket_list

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)netstat\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+-ano/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
