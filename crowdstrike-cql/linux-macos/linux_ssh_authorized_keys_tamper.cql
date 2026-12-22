// Description: Flags writes to SSH authorized_keys files.
// CVE: No specific CVE mapped
// Severity: HIGH
// Related YARA-L rule: linux_ssh_authorized_keys_tamper
// MITRE ATT&CK: T1098.004
// Enterprise visibility: Partial

#event_simpleName=/FileWritten/ | TargetFileName=/\.ssh\/authorized_keys$/ | table([@timestamp, cid, ComputerName, UserName, TargetFileName])
