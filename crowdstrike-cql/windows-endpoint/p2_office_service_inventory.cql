// Description: Office starts a query for all service states.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: A document process rarely needs a full service inventory.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Check support macros and remote target arguments.
// MITRE ATT&CK: T1007
// Enterprise visibility: Direct
// Related YARA-L rule: p2_office_service_inventory

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)sc\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+query\s+/i
| CommandLine=/state=\s+all/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
