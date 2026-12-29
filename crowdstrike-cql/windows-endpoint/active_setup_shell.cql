// Description: An Active Setup component receives a PowerShell startup command.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1547.014
// Technique scope: Active Setup (Direct)
// Rule name: Active Setup component receives a PowerShell startup command
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: active_setup_component_receives_a_powershell_startup_command
// Severity: HIGH
// Rationale: The component can execute as users sign in.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Validate signed packaging workflows and check the registered component ID.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\\Active\s+Setup\\Installed\s+Components/i
| CommandLine=/\/v\s+StubPath/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/powershell\.exe/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
