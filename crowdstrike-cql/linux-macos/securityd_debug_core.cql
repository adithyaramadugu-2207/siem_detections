// Description: LLDB targets securityd by name with an explicit core capture request.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1555.002
// Technique scope: Securityd Memory (Partial)
// Rule name: LLDB targets securityd by name with an explicit core capture request
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | macOS
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: lldb_targets_securityd_by_name_with_an_explicit_core_capture_request
// Severity: HIGH
// Rationale: A memory snapshot of the security daemon could expose credential material.
// Source: macOS process creation with host, target image and arguments.
// Tuning: Confirm the target binary and approved diagnostics. Check attachment outcome and protect any resulting dump.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)lldb$/i
| CommandLine=/\s+-n\s+securityd\s+/i
| CommandLine=/process\s+save-core/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
