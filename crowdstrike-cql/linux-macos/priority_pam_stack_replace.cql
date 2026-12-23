// Description: Copy utility replaces a protected PAM service configuration from temporary storage.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: An authentication stack change can subvert login checks.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Check package updates and compare the resulting stack with the approved configuration.
// MITRE ATT&CK: T1556.003
// Enterprise visibility: Partial
// Related YARA-L rule: priority_pam_stack_replace

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)cp$/i
| CommandLine=/\s\/tmp\//i
| CommandLine=/\s\/etc\/pam\.d\/(sshd|login|sudo|common-auth)\s*$/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
