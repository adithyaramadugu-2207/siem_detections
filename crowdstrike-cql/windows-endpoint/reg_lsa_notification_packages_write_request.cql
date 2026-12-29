// Description: Reg.exe requests a write to the LSA Notification Packages value. Confirm the registry change and inspect any referenced authentication modules.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1556.002
// Technique scope: Password Filter DLL (Partial)
// Rule name: Reg.exe requests a write to the LSA Notification Packages value
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: reg_lsa_notification_packages_write_request
// Severity: HIGH
// Rationale: A password filter registration can expose future password changes.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Validate domain password policy components and confirm new modules.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/\\Control\\Lsa/i
| CommandLine=/\/v\s+/i
| CommandLine=/Notification\s+Packages/i
| CommandLine=/REG_MULTI_SZ/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
