// Description: Office starts event log enumeration.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Identifying log channels may precede evidence removal.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Review diagnostics and confirm the subcommand.
// MITRE ATT&CK: T1654
// Enterprise visibility: Direct
// Related YARA-L rule: p2_office_event_log_list

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)wevtutil\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+el/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
