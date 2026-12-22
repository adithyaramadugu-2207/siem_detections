// Description: Flags commands that reference the Linux shadow password file.
// CVE: No specific CVE mapped
// Severity: HIGH
// Related YARA-L rule: linux_passwd_shadow_credential_access
// MITRE ATT&CK: T1003.008
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | CommandLine=/(cat|grep|awk|cp|tar).*\/etc\/shadow/ | table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine])
