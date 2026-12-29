// Description: Reg.exe requests an AppCertDLLs library addition. Verify the resulting state and review the initiating process and user.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1546.009
// Technique scope: AppCert DLLs (Direct)
// Rule name: Reg.exe requests an AppCertDLLs library addition
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: reg_appcertdlls_add_request
// Severity: HIGH
// Rationale: A registration can influence future process creation.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Inspect application compatibility deployments and resulting library loads.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/\\Control\\Session\s+Manager\\AppCertDlls/i
| CommandLine=/\.dll\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
