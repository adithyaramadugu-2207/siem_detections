// Description: Environment utility persists a machine-wide .NET domain manager assembly override.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Subsequent managed processes may load an unexpected assembly.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Check approved runtime instrumentation, type override and loaded assembly.
// MITRE ATT&CK: T1574.014
// Enterprise visibility: Partial
// Related YARA-L rule: watch_domain_manager_override

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)setx\.exe$/i
| CommandLine=/APPDOMAIN_MANAGER_ASM/i
| CommandLine=/\s+\/M/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
