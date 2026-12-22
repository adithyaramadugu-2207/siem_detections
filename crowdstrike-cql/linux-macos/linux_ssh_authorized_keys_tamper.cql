// Description: Flags writes to SSH authorized_keys files.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1098.004
// Severity: HIGH
// Related YARA-L rule: linux_ssh_authorized_keys_tamper

#event_simpleName=/FileWritten/ | TargetFileName=/\.ssh\/authorized_keys$/ | table([@timestamp, cid, ComputerName, UserName, TargetFileName])
