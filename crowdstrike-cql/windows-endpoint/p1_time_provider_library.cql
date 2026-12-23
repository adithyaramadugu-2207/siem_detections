// Description: Registry console sets a time provider DLL.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: The time service may load the new provider with service privileges.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Baseline hypervisor guest tools and time synchronization agents.
// MITRE ATT&CK: T1547.003
// Enterprise visibility: Direct
// Related YARA-L rule: p1_time_provider_library

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/\\Services\\W32Time\\TimeProviders/i
| CommandLine=/\/v\s+DllName/i
| CommandLine=/\.dll\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
