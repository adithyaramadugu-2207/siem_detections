// Description: Office requests process names and identifiers through WMIC.
// CVE: No specific CVE mapped
// Rule name: Office requests process names and identifiers through WMIC
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_requests_process_names_and_identifiers_through_wmic
// Severity: MEDIUM
// Rationale: Process inventory can reveal monitoring tools.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Check management workbooks and query filters.
// MITRE ATT&CK: T1057
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)wmic\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/process\s+get/i
| CommandLine=/processid/i
| CommandLine=/name/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
