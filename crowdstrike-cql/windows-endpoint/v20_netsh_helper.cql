// Description: Netsh requests registration of a helper library.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A registered helper can execute when the network utility starts.
// Source: Process creation with complete executable path, host and arguments.
// Tuning: Validate approved networking software and signed helper locations.
// MITRE ATT&CK: T1546.007
// Enterprise visibility: Direct
// Related YARA-L rule: v20_netsh_helper

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])netsh\.exe$/i
| CommandLine=/add helper/i
| CommandLine=/\.dll/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
