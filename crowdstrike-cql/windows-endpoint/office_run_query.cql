// Description: Office queries startup registry entries.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1012
// Technique scope: Query Registry (Direct)
// Rule name: Office queries startup registry entries
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_queries_startup_registry_entries
// Severity: MEDIUM
// Rationale: The query can reveal existing persistence locations.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Verify legitimate startup diagnostics and requested values.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+query\s+/i
| CommandLine=/\\CurrentVersion\\Run/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
