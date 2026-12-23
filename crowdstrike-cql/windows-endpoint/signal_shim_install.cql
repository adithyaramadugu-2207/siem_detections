// Description: Quiet shim database installation references a temporary file.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Installed compatibility shims can change how trusted programs execute.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Check packaging systems and validate the database registration and targeted binaries.
// MITRE ATT&CK: T1546.011
// Enterprise visibility: Direct
// Related YARA-L rule: signal_shim_install

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)sdbinst\.exe$/i
| CommandLine=/\s+-q\s+/i
| CommandLine=/\\Temp\\/i
| CommandLine=/\.sdb\b/i
| CommandLine!=/\s-u\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
