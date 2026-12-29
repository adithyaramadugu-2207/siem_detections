// Description: Netsh requests disabling all Windows firewall profiles.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1686.003
// Technique scope: Windows Host Firewall (Direct)
// Rule name: Netsh requests disabling all Windows firewall profiles
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: netsh_requests_disabling_all_windows_firewall_profiles
// Severity: HIGH
// Rationale: Host traffic filtering may be removed across every network profile.
// Source: Process creation with complete executable path, host and arguments.
// Tuning: Check troubleshooting approvals and verify immediate re-enablement.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])netsh\.exe$/i
| CommandLine=/advfirewall/i
| CommandLine=/allprofiles/i
| CommandLine=/state off/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
