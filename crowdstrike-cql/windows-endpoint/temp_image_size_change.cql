// Description: The filesystem utility requests a size change for an executable in user temporary storage.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1027.001
// Technique scope: Binary Padding (Partial)
// Rule name: Filesystem utility requests a size change for an executable in user temporary storage
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: filesystem_utility_requests_a_size_change_for_an_executable_in_user_temporary_storage
// Severity: MEDIUM
// Rationale: Extending an image can conceal its original representation.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Verify file growth, unchanged executable sections and appended bytes and exclude installers.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)fsutil\.exe$/i
| CommandLine=/file\s+seteof/i
| CommandLine=/\\AppData\\Local\\Temp/i
| CommandLine=/\.exe\s+/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
