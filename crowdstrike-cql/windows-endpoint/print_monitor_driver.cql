// Description: Registry console assigns a DLL to a print port monitor.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1547.010
// Technique scope: Port Monitors (Direct)
// Rule name: Registry console assigns a DLL to a print port monitor
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: registry_console_assigns_a_dll_to_a_print_port_monitor
// Severity: HIGH
// Rationale: The spooler can load registered libraries with elevated privileges.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Baseline managed print installations and confirm module signatures.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\\Control\\Print\\Monitors/i
| CommandLine=/\/v\s+Driver/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/\.dll\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
