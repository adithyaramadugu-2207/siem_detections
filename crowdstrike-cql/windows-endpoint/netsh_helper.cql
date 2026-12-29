// Description: Netsh requests registration of a helper library.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1546.007
// Technique scope: Netsh Helper DLL (Direct)
// Rule name: Netsh requests registration of a helper library
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: netsh_requests_registration_of_a_helper_library
// Severity: HIGH
// Rationale: A registered helper can execute when the network utility starts.
// Source: Process creation with complete executable path, host and arguments.
// Tuning: Validate approved networking software and signed helper locations.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])netsh\.exe$/i
| CommandLine=/add helper/i
| CommandLine=/\.dll/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
