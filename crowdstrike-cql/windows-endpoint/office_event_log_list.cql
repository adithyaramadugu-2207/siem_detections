// Description: Office starts event log enumeration.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1654
// Technique scope: Log Enumeration (Direct)
// Rule name: Office starts event log enumeration
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_starts_event_log_enumeration
// Severity: MEDIUM
// Rationale: Identifying log channels may precede evidence removal.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Review diagnostics and confirm the subcommand.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)wevtutil\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+el/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
