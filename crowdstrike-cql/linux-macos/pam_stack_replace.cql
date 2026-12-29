// Description: Copy utility replaces a protected PAM service configuration from temporary storage.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1556.003
// Technique scope: Pluggable Authentication Modules (Partial)
// Rule name: Copy utility replaces a protected PAM service configuration from temporary storage
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Unix
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: copy_utility_replaces_a_protected_pam_service_configuration_from_temporary_storage
// Severity: HIGH
// Rationale: An authentication stack change can subvert login checks.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Check package updates and compare the resulting stack with the approved configuration.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)cp$/i
| CommandLine=/\s\/tmp\//i
| CommandLine=/\s\/etc\/pam\.d\/(sshd|login|sudo|common-auth)\s*$/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
