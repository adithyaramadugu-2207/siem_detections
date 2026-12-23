// Description: CMSTP silently processes a temporary connection profile.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: An untrusted profile can invoke external programs.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Inspect the INF and exclude signed VPN rollouts.
// MITRE ATT&CK: T1218.003
// Enterprise visibility: Direct
// Related YARA-L rule: p2_cmstp_temp_profile

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)cmstp\.exe$/i
| CommandLine=/\s+\/s\s+/i
| CommandLine=/\\Temp\\/i
| CommandLine=/\.inf/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
