// Description: Flags writes to SSH authorized_keys files.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1098.004
// Technique scope: SSH Authorized Keys (Partial)
// Rule name: Writes to SSH authorized_keys files
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: /FileWritten/
// Query fields: #event_simpleName, TargetFileName, @timestamp, cid, ComputerName, UserName
// Related YARA-L rule: writes_to_ssh_authorized_keys_files
// Severity: HIGH
// Enterprise visibility: Partial

#event_simpleName=/FileWritten/ | TargetFileName=/\.ssh\/authorized_keys$/ | table([@timestamp, cid, ComputerName, UserName, TargetFileName])
