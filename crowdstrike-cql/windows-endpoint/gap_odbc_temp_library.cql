// Description: ODBC configuration utility requests registration of a DLL from a temporary path.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: The trusted utility can load untrusted code.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Verify signed database client installers and staging folders.
// MITRE ATT&CK: T1218.008
// Enterprise visibility: Direct
// Related YARA-L rule: gap_odbc_temp_library

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)odbcconf\.exe$/i
| CommandLine=/REGSVR/i
| CommandLine=/\\Temp\\/i
| CommandLine=/\.dll\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
