// Description: Registry console writes the LSA notification package list.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A password filter registration can expose future password changes.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Validate domain password policy components and confirm new modules.
// MITRE ATT&CK: T1556.002
// Enterprise visibility: Partial
// Related YARA-L rule: p1_lsa_notification_packages

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/\\Control\\Lsa/i
| CommandLine=/\/v\s+/i
| CommandLine=/Notification\s+Packages/i
| CommandLine=/REG_MULTI_SZ/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
