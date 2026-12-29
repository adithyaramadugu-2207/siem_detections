// Description: Mach-O editing utility requests adding a temporary dynamic library to an installed application.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1546.006
// Technique scope: LC_LOAD_DYLIB Addition (Direct)
// Rule name: Mach-O editing utility requests adding a temporary dynamic library to an installed application
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Unix
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: mach_o_editing_utility_requests_adding_a_temporary_dynamic_library_to_an_installed_application
// Severity: HIGH
// Rationale: An added library load command can execute code at application startup.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Verify approved instrumentation, actual load commands and application signing state.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)insert_dylib$/i
| CommandLine=/\s(\/private)?\/tmp\/\S+\.dylib\s/i
| CommandLine=/\/Applications\//i
| CommandLine=/\.app\/Contents\/MacOS\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
