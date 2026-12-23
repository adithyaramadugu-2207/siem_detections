// Description: IIS administration utility installs a native module from a public user directory.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: An untrusted library may execute in web worker processes.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Review IIS change tickets and verify module signature and worker load.
// MITRE ATT&CK: T1505.004
// Enterprise visibility: Direct
// Related YARA-L rule: signal_iis_public_module

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)appcmd\.exe$/i
| CommandLine=/\s+install\s+module\s+/i
| CommandLine=/\/image:/i
| CommandLine=/\\Users\\Public\\/i
| CommandLine=/\.dll\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
