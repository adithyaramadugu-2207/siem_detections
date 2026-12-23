// Description: Office queries startup registry entries.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: The query can reveal existing persistence locations.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Verify legitimate startup diagnostics and requested values.
// MITRE ATT&CK: T1012
// Enterprise visibility: Direct
// Related YARA-L rule: p2_office_run_query

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+query\s+/i
| CommandLine=/\\CurrentVersion\\Run/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
