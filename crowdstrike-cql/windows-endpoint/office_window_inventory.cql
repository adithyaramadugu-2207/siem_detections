// Description: Office launches a verbose task listing with window information.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1010
// Technique scope: Application Window Discovery (Partial)
// Rule name: Office launches a verbose task listing with window information
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_launches_a_verbose_task_listing_with_window_information
// Severity: LOW
// Rationale: Window titles can expose interactive applications.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Check reporting add-ins and whether output included window titles.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)tasklist\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+\/v/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
