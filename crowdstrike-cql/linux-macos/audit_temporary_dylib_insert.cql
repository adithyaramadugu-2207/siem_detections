// Description: Mach-O editing utility requests adding a temporary dynamic library to an installed application.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: An added library load command can execute code at application startup.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Verify approved instrumentation, actual load commands and application signing state.
// MITRE ATT&CK: T1546.006
// Enterprise visibility: Direct
// Related YARA-L rule: audit_temporary_dylib_insert

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)insert_dylib$/i
| CommandLine=/\s(\/private)?\/tmp\/\S+\.dylib\s/i
| CommandLine=/\/Applications\//i
| CommandLine=/\.app\/Contents\/MacOS\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
