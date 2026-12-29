// Description: The macOS security utility requests a decrypted keychain dump.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1555.001
// Technique scope: Keychain (Direct)
// Rule name: MacOS security utility requests a decrypted keychain dump
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | macOS
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: macos_security_utility_requests_a_decrypted_keychain_dump
// Severity: HIGH
// Rationale: Decrypted entries may expose multiple credentials.
// Source: Process creation with complete executable path, host and arguments.
// Tuning: Exclude supervised keychain migrations after reviewing parent identity.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])security$/i
| CommandLine=/dump-keychain/i
| CommandLine=/ -d/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
