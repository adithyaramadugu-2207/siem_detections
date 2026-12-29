// Description: Flags BLF file writes in user-writable Windows directories.
// CVE: CVE-2025-29824 (CLFS activity, exploitation unconfirmed)
// MITRE ATT&CK: Unmapped
// Technique scope: Context only (no Enterprise technique assigned)
// Rule name: Non-SYSTEM BLF file creation in a user-writable path with a SYSTEM shell or loader on the same host
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: /FileWritten$/
// Query fields: #event_simpleName, TargetFileName, @timestamp, cid, aid, ComputerName
// Related YARA-L rule: non_system_blf_file_creation_in_a_user_writable_path_with_a_system_shell_or_loader_on_the_same_host
// Reference: https://www.microsoft.com/en-us/security/blog/2025/04/08/exploitation-of-clfs-zero-day-leads-to-ransomware-activity/
// Severity: HIGH
// Enterprise visibility: Context
// Scope: File evidence only. Correlate the same host with a SYSTEM shell within five minutes in the SIEM.

#event_simpleName=/FileWritten$/
| TargetFileName=/\\(Users|Temp|ProgramData)\\.*\.blf$/i
| table([@timestamp, cid, aid, ComputerName, TargetFileName])
