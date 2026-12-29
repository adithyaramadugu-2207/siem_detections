// Description: ODBC configuration utility requests registration of a DLL from a temporary path.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1218.008
// Technique scope: Odbcconf (Direct)
// Rule name: ODBC configuration utility requests registration of a DLL from a temporary path
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: odbc_configuration_utility_requests_registration_of_a_dll_from_a_temporary_path
// Severity: HIGH
// Rationale: The trusted utility can load untrusted code.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Verify signed database client installers and staging folders.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)odbcconf\.exe$/i
| CommandLine=/REGSVR/i
| CommandLine=/\\Temp\\/i
| CommandLine=/\.dll\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
