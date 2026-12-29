// Description: Registry utility sets the driver for a print processor.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1547.012
// Technique scope: Print Processors (Direct)
// Rule name: Registry utility sets the driver for a print processor
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: registry_utility_sets_the_driver_for_a_print_processor
// Severity: HIGH
// Rationale: A new print processor library can load inside the privileged spooler.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Review print management jobs and compare the loaded module against the signed print package.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\\Control\\Print\\Environments/i
| CommandLine=/\\Print\s+Processors\\/i
| CommandLine=/\/v\s+Driver/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/\.dll\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
