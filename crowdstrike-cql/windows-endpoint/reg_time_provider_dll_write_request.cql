// Description: Reg.exe requests a Windows time provider DLL change. Verify the resulting state and review the initiating process and user.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1547.003
// Technique scope: Time Providers (Direct)
// Rule name: Reg.exe requests a Windows time provider DLL change
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: reg_time_provider_dll_write_request
// Severity: HIGH
// Rationale: The time service may load the new provider with service privileges.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Baseline hypervisor guest tools and time synchronization agents.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/\\Services\\W32Time\\TimeProviders/i
| CommandLine=/\/v\s+DllName/i
| CommandLine=/\.dll\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
