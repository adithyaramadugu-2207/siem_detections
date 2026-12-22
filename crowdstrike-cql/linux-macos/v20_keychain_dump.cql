// Description: The macOS security utility requests a decrypted keychain dump.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Decrypted entries may expose multiple credentials.
// Source: Process creation with complete executable path, host and arguments.
// Tuning: Exclude supervised keychain migrations after reviewing parent identity.
// MITRE ATT&CK: T1555.001
// Enterprise visibility: Direct
// Related YARA-L rule: v20_keychain_dump

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])security$/i
| CommandLine=/dump-keychain/i
| CommandLine=/ -d/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
