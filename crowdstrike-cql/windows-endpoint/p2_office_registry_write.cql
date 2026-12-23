// Description: Office requests a startup registry write with explicit value data.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Document-driven registry changes can establish automatic startup.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Check the final key and exclude approved add-in setup.
// MITRE ATT&CK: T1112
// Enterprise visibility: Direct
// Related YARA-L rule: p2_office_registry_write

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\\CurrentVersion\\Run/i
| CommandLine=/\s+\/d\s+/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
