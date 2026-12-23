// Description: LLDB targets securityd by name with an explicit core capture request.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A memory snapshot of the security daemon could expose credential material.
// Source: macOS process creation with host, target image and arguments.
// Tuning: Confirm the target binary and approved diagnostics. Check attachment outcome and protect any resulting dump.
// MITRE ATT&CK: T1555.002
// Enterprise visibility: Partial
// Related YARA-L rule: review_securityd_debug_core

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)lldb$/i
| CommandLine=/\s+-n\s+securityd\s+/i
| CommandLine=/process\s+save-core/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
