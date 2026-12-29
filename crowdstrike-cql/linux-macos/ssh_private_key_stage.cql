// Description: The SSH private key path is copied to temporary storage.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1552.004
// Technique scope: Private Keys (Partial)
// Rule name: SSH private key path is copied to temporary storage
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Unix
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: ssh_private_key_path_is_copied_to_temporary_storage
// Severity: HIGH
// Rationale: Moving key material outside its normal directory increases exposure.
// Source: Unix process creation with host, full executable path and original arguments.
// Tuning: Validate backup tooling and verify key type without collecting key contents.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)cp$/i
| CommandLine=/\/\.ssh\/id_rsa\s/i
| CommandLine=/\s\/tmp\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
