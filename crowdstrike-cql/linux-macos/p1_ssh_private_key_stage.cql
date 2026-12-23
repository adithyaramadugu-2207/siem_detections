// Description: The SSH private key path is copied to temporary storage.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Moving key material outside its normal directory increases exposure.
// Source: Unix process creation with host, full executable path and original arguments.
// Tuning: Validate backup tooling and verify key type without collecting key contents.
// MITRE ATT&CK: T1552.004
// Enterprise visibility: Partial
// Related YARA-L rule: p1_ssh_private_key_stage

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)cp$/i
| CommandLine=/\/\.ssh\/id_rsa\s/i
| CommandLine=/\s\/tmp\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
