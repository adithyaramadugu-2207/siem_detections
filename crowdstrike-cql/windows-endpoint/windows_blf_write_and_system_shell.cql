// Description: Collects BLF writes in user-writable directories and SYSTEM shell or loader launches for correlation.
// CVE: CVE-2025-29824 (CLFS activity, exploitation unconfirmed)
// MITRE ATT&CK: Unmapped
// Technique scope: Context only (no Enterprise technique assigned)
// Rule name: Non-SYSTEM BLF file creation in a user-writable path with a SYSTEM shell or loader on the same host
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: /FileWritten$/, ProcessRollup2
// Query fields: #event_simpleName, TargetFileName, @timestamp, cid, aid, ComputerName, UserName, ImageFileName, CommandLine
// Related YARA-L rule: non_system_blf_file_creation_in_a_user_writable_path_with_a_system_shell_or_loader_on_the_same_host
// Reference: https://www.microsoft.com/en-us/security/blog/2025/04/08/exploitation-of-clfs-zero-day-leads-to-ransomware-activity/
// Severity: HIGH
// Enterprise visibility: Context
// Scope: Enrich file events with writer identity. Confirm a non-SYSTEM writer and SYSTEM child on the same cid and aid within 5m.

(#event_simpleName=/FileWritten$/ TargetFileName=/\\(Users|Temp|ProgramData)\\.*\.blf$/i)
OR
(#event_simpleName=ProcessRollup2 UserName=/(^|\\)(SYSTEM|S-1-5-18)$/i
 ImageFileName=/(^|\\)(cmd|powershell|pwsh|rundll32|regsvr32)\.exe$/i)
| table([@timestamp, cid, aid, ComputerName, #event_simpleName, UserName, TargetFileName, ImageFileName, CommandLine])
