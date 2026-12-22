// Description: Flags BLF file writes in user-writable Windows directories.
// CVE: CVE-2025-29824 (CLFS activity, exploitation unconfirmed)
// Reference: https://www.microsoft.com/en-us/security/blog/2025/04/08/exploitation-of-clfs-zero-day-leads-to-ransomware-activity/
// MITRE ATT&CK: T1068
// Severity: HIGH
// Related YARA-L rule: windows_blf_write_and_system_shell

#event_simpleName=/FileWritten$/
| TargetFileName=/\\(Users|Temp|ProgramData)\\.*\.blf$/i
| table([@timestamp, cid, aid, ComputerName, TargetFileName])
