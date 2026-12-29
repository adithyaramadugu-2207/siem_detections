// Description: Office requests a startup registry write with explicit value data.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1112
// Technique scope: Modify Registry (Direct)
// Rule name: Office requests a startup registry write with explicit value data
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_requests_a_startup_registry_write_with_explicit_value_data
// Severity: HIGH
// Rationale: Document-driven registry changes can establish automatic startup.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Check the final key and exclude approved add-in setup.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\\CurrentVersion\\Run/i
| CommandLine=/\s+\/d\s+/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
