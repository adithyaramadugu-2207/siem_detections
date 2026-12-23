// Description: Office requests process names and identifiers through WMIC.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Process inventory can reveal monitoring tools.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Check management workbooks and query filters.
// MITRE ATT&CK: T1057
// Enterprise visibility: Direct
// Related YARA-L rule: p2_office_process_inventory

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)wmic\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/process\s+get/i
| CommandLine=/processid/i
| CommandLine=/name/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
