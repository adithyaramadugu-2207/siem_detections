// Description: An Active Setup component receives a PowerShell startup command.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: The component can execute as users sign in.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Validate signed packaging workflows and check the registered component ID.
// MITRE ATT&CK: T1547.014
// Enterprise visibility: Direct
// Related YARA-L rule: priority_active_setup_shell

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\\Active\s+Setup\\Installed\s+Components/i
| CommandLine=/\/v\s+StubPath/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/powershell\.exe/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
