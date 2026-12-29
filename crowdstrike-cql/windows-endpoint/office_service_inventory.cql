// Description: Office starts a query for all service states.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1007
// Technique scope: System Service Discovery (Direct)
// Rule name: Office starts a query for all service states
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_starts_a_query_for_all_service_states
// Severity: LOW
// Rationale: A document process rarely needs a full service inventory.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Check support macros and remote target arguments.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)sc\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+query\s+/i
| CommandLine=/state=\s+all/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
