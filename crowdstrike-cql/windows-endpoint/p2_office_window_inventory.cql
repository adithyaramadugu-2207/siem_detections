// Description: Office launches a verbose task listing with window information.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Window titles can expose interactive applications.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Check reporting add-ins and whether output included window titles.
// MITRE ATT&CK: T1010
// Enterprise visibility: Partial
// Related YARA-L rule: p2_office_window_inventory

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)tasklist\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+\/v/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
