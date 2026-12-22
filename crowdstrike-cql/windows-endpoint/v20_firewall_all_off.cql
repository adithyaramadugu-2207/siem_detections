// Description: Netsh requests disabling all Windows firewall profiles.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Host traffic filtering may be removed across every network profile.
// Source: Process creation with complete executable path, host and arguments.
// Tuning: Check troubleshooting approvals and verify immediate re-enablement.
// MITRE ATT&CK: T1686.003
// Enterprise visibility: Direct
// Related YARA-L rule: v20_firewall_all_off

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])netsh\.exe$/i
| CommandLine=/advfirewall/i
| CommandLine=/allprofiles/i
| CommandLine=/state off/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
